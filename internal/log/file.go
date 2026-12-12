package log

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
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

const (
	fileMode = 0o600 // logs hold IP addresses, which are personal data (specs/004)
	dirMode  = 0o750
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
	base  string
	f     *os.File
	bw    *bufio.Writer
	size  int64
	start time.Time // time of the oldest record in the file
}

type rotatedFile struct {
	name  string
	size  int64
	start time.Time
}

// fileSink writes one file per log type, in Dir, and keeps them within MaxSize bytes
// in total and MaxAge of age. The active file of a type is renamed to
// <type>-<time of its oldest record>.log when it reaches its segment size or age.
// Rotated files are deleted, oldest first, when the total passes MaxSize, and when
// their oldest record is MaxAge old.
type fileSink struct {
	dir     string
	maxSize int64
	maxAge  time.Duration
	segSize int64
	segAge  time.Duration
	now     func() time.Time
	report  func(error)

	files   [len(fileBases)]activeFile
	rotated []rotatedFile // sorted by start
	total   int64         // bytes of active and rotated files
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
		dir:     opts.Dir,
		maxSize: opts.MaxSize,
		maxAge:  opts.MaxAge,
		segSize: max(opts.MaxSize/segmentsBySize, 1),
		segAge:  max(opts.MaxAge/segmentsByAge, time.Nanosecond),
		now:     now,
		report:  func(error) {},
	}
	for i, b := range fileBases {
		s.files[i].base = b
	}
	if err := os.MkdirAll(opts.Dir, dirMode); err != nil {
		return nil, fmt.Errorf("log: %w", err)
	}
	if err := s.scan(); err != nil {
		return nil, fmt.Errorf("log: %w", err)
	}
	s.prune(now())
	return s, nil
}

func (s *fileSink) setReport(f func(error)) { s.report = f }

// scan finds the rotated files of earlier runs and rotates the active files left by
// them, so that all old records count against the limits.
func (s *fileSink) scan() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		start, ok := parseRotatedName(e.Name())
		if !ok {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		s.addRotated(rotatedFile{name: e.Name(), size: info.Size(), start: start})
		s.total += info.Size()
	}
	for i := range s.files {
		a := &s.files[i]
		path := filepath.Join(s.dir, a.base+".log")
		info, err := os.Stat(path)
		if err != nil || info.Size() == 0 {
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

// parseRotatedName returns the time in the name of a rotated file.
func parseRotatedName(name string) (time.Time, bool) {
	for _, b := range fileBases {
		rest, ok := strings.CutPrefix(name, b+"-")
		if !ok {
			continue
		}
		rest, ok = strings.CutSuffix(rest, ".log")
		if !ok || len(rest) < len(rotatedLayout) {
			return time.Time{}, false
		}
		if extra := rest[len(rotatedLayout):]; extra != "" {
			n, ok := strings.CutPrefix(extra, "-")
			if _, err := strconv.ParseUint(n, 10, 32); !ok || err != nil {
				return time.Time{}, false
			}
		}
		t, err := time.Parse(rotatedLayout, rest[:len(rotatedLayout)])
		return t, err == nil
	}
	return time.Time{}, false
}

// firstRecordTime reads the time of the first record of a log file, or returns
// fallback.
func firstRecordTime(path string, fallback time.Time) time.Time {
	f, err := os.Open(path) // #nosec G304 -- path is inside the configured log folder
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
	now := s.now()
	if a.size > 0 && (a.size+n > s.segSize || now.Sub(a.start) >= s.segAge) {
		s.report(s.rotate(a))
		s.prune(now)
	}
	if a.f == nil {
		if err := s.open(a); err != nil {
			return err
		}
	}
	if a.size == 0 {
		a.start = r.time
	}
	_, _ = a.bw.Write(r.buf)
	if err := a.bw.WriteByte('\n'); err != nil {
		s.closeActive(a)
		return err
	}
	a.size += n
	s.total += n
	if s.total > s.maxSize {
		s.pruneSize()
	}
	return nil
}

func (s *fileSink) open(a *activeFile) error {
	path := filepath.Join(s.dir, a.base+".log")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, fileMode) // #nosec G304 -- fixed name in the log folder
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	// A file that appeared since the last rotation is kept and counted.
	s.total += info.Size() - a.size
	a.size = info.Size()
	a.f = f
	if a.bw == nil {
		a.bw = bufio.NewWriterSize(f, 64<<10)
	} else {
		a.bw.Reset(f)
	}
	return nil
}

// closeActive closes the file of a after an error. Buffered data is lost; the next
// record opens the file again.
func (s *fileSink) closeActive(a *activeFile) {
	if a.f != nil {
		_ = a.f.Close()
		a.f = nil
	}
}

// rotate closes the active file of a and renames it after its oldest record.
func (s *fileSink) rotate(a *activeFile) error {
	if a.f != nil {
		err := a.bw.Flush()
		if cerr := a.f.Close(); err == nil {
			err = cerr
		}
		a.f = nil
		if err != nil {
			return err
		}
	}
	name := a.base + "-" + a.start.UTC().Format(rotatedLayout) + ".log"
	for i := 1; fileExists(filepath.Join(s.dir, name)); i++ {
		name = a.base + "-" + a.start.UTC().Format(rotatedLayout) + "-" + strconv.Itoa(i) + ".log"
	}
	if err := os.Rename(filepath.Join(s.dir, a.base+".log"), filepath.Join(s.dir, name)); err != nil {
		return err
	}
	s.addRotated(rotatedFile{name: name, size: a.size, start: a.start})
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

// prune deletes rotated files whose oldest record is MaxAge old, then the oldest
// files while the total passes MaxSize.
func (s *fileSink) prune(now time.Time) {
	for len(s.rotated) > 0 && now.Sub(s.rotated[0].start) >= s.maxAge {
		s.deleteOldest()
	}
	s.pruneSize()
}

func (s *fileSink) pruneSize() {
	for s.total > s.maxSize && len(s.rotated) > 0 {
		s.deleteOldest()
	}
}

func (s *fileSink) deleteOldest() {
	f := s.rotated[0]
	if err := os.Remove(filepath.Join(s.dir, f.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.report(err)
	}
	s.rotated = s.rotated[1:]
	s.total -= f.size
}

func (s *fileSink) flush() error {
	var errs []error
	for i := range s.files {
		a := &s.files[i]
		if a.f == nil {
			continue
		}
		if err := a.bw.Flush(); err != nil {
			s.closeActive(a)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// maintain rotates active files by age and deletes old rotated files, even when no
// record arrives.
func (s *fileSink) maintain() {
	now := s.now()
	for i := range s.files {
		a := &s.files[i]
		if a.size > 0 && now.Sub(a.start) >= s.segAge {
			s.report(s.rotate(a))
		}
	}
	s.prune(now)
}

func (s *fileSink) close() error {
	err := s.flush()
	for i := range s.files {
		a := &s.files[i]
		if a.f != nil {
			if cerr := a.f.Close(); err == nil {
				err = cerr
			}
			a.f = nil
		}
	}
	return err
}

func (s *fileSink) abort() {}
