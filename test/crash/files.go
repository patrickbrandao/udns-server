package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Files of the data folder (docs/storage.md).
const (
	databaseFile     = "udns.db"
	walFile          = databaseFile + "-wal"
	shmFile          = databaseFile + "-shm"
	schemaCopyPrefix = databaseFile + ".schema-"
	keptSchemaCopies = 2 // specs/004: two newest copies made before a migration are kept
)

// schemaCopyFile is the name of the copy of a database of the given schema version.
func schemaCopyFile(version int) string { return fmt.Sprintf("%s%d", schemaCopyPrefix, version) }

// parseSchemaCopy parses the schema version from a completed migration copy name (udns.db.schema-<n>, n >= 1).
func parseSchemaCopy(name string) (int, bool) {
	suffix, ok := strings.CutPrefix(name, schemaCopyPrefix)
	if !ok {
		return 0, false
	}
	version, err := strconv.Atoi(suffix)
	if err != nil || version < 1 || strconv.Itoa(version) != suffix {
		return 0, false
	}
	return version, true
}

// walState is what the write-ahead log of SQLite has (https://sqlite.org/fileformat2.html,
// section 4): the killed process tells by it how far it got.
type walState struct {
	frames int // up to the last one that confirms a transaction
	loose  int // the valid ones after it, of a transaction that was never confirmed
	// schema is the version of the schema in the last copy of the first page, or -1 if there is none.
	schema int
}

// readWAL reads a log as a recovery does: up to the first frame that is not of it.
func readWAL(path string) (s walState, err error) {
	s.schema = -1
	b, err := os.ReadFile(path) //nolint:gosec // G304: in the folder of this test
	if errors.Is(err, fs.ErrNotExist) || err == nil && len(b) < 32 {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	var order binary.ByteOrder = binary.LittleEndian
	switch binary.BigEndian.Uint32(b) {
	case 0x377f0682:
	case 0x377f0683:
		order = binary.BigEndian
	default:
		return s, nil // its header was being written
	}
	var s0, s1 uint32
	sum := func(b []byte) {
		for ; len(b) >= 8; b = b[8:] {
			s0 += order.Uint32(b) + s1
			s1 += order.Uint32(b[4:]) + s0
		}
	}
	valid := func(b []byte) bool { return binary.BigEndian.Uint32(b) == s0 && binary.BigEndian.Uint32(b[4:]) == s1 }
	sum(b[:24])
	if !valid(b[24:]) {
		return s, nil
	}
	schema := -1 // of the transaction being read
	salt, size := b[16:24], 24+int(binary.BigEndian.Uint32(b[8:]))
	for rest := b[32:]; len(rest) >= size && size > 24; rest = rest[size:] {
		sum(rest[:8])
		sum(rest[24:size])
		if !bytes.Equal(rest[8:16], salt) || !valid(rest[16:]) {
			break
		}
		s.loose++
		if binary.BigEndian.Uint32(rest) == 1 {
			schema = schemaOf(rest[24:])
		}
		if binary.BigEndian.Uint32(rest[4:]) != 0 { // the size of the database, in the last frame of a transaction
			s.frames, s.loose, s.schema = s.frames+s.loose, 0, schema
		}
	}
	return s, nil
}

// schemaOf reads the version of the schema in the first page of a database; 0 is the one of a database
// without tables.
func schemaOf(page []byte) int {
	if len(page) < 64 {
		return 0
	}
	return int(binary.BigEndian.Uint32(page[60:]))
}

// checkpoint is how far the content of the log went to the database, from the shared memory file
// of SQLite (wal.c, WalCkptInfo, after the two copies of WalIndexHdr): SQLite sets attempted before
// it writes the first page to the database, and done after the last one is there.
type checkpoint struct{ attempted, done uint32 }

// readCheckpoint reads it while the other process runs, too: closing a file that this process
// does not have locked takes no lock from the other one.
func readCheckpoint(path string) (c checkpoint, err error) {
	f, err := os.Open(path) //nolint:gosec // G304: in the folder of this test
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	defer func() { _ = f.Close() }()
	var b [36]byte
	if _, err := f.ReadAt(b[:], 96); errors.Is(err, io.EOF) {
		return c, nil
	} else if err != nil {
		return c, err
	}
	// In the order of the machine, which is little endian in all the ones that the product runs on.
	return checkpoint{attempted: binary.LittleEndian.Uint32(b[32:]), done: binary.LittleEndian.Uint32(b[:])}, nil
}

// running reports whether a checkpoint is in progress. opened is how it was right after the
// process opened the database: a recovery sets attempted without any checkpoint.
func (c checkpoint) running(opened checkpoint) bool { return c.attempted > c.done && c != opened }

// leftovers is what a killed process left, for where and startPoint.
type leftovers struct {
	wal        walState
	checkpoint checkpoint
	hasLog     bool
	schema     int  // the version of the schema, with what is in the log
	copied     bool // at least one completed copy of the database of an older schema is there
	// Of the shared memory file, which has the index of the log: when it changed, and whether the index
	// is there. A start that finds a log empties the file and makes the index again.
	indexTime time.Time
	indexed   bool
}

func readLeft(dir string) (l leftovers, err error) {
	if l.wal, err = readWAL(filepath.Join(dir, walFile)); err != nil {
		return l, err
	}
	if l.checkpoint, err = readCheckpoint(filepath.Join(dir, shmFile)); err != nil {
		return l, err
	}
	sizes := map[string]int64{}
	for _, name := range []string{walFile, shmFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return l, err
		}
		sizes[name] = info.Size()
		if name == shmFile {
			l.indexTime = info.ModTime()
		}
	}
	_, l.hasLog = sizes[walFile]
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return l, err
	}
	for _, e := range entries {
		if _, ok := parseSchemaCopy(e.Name()); ok {
			l.copied = true
			break
		}
	}
	// isInit of WalIndexHdr.
	b, err := beginning(filepath.Join(dir, shmFile), 13)
	if err != nil {
		return l, err
	}
	l.indexed = len(b) == 13 && b[12] != 0
	if l.schema = l.wal.schema; l.schema < 0 {
		page, err := beginning(filepath.Join(dir, databaseFile), 64)
		if err != nil {
			return l, err
		}
		l.schema = schemaOf(page)
	}
	return l, nil
}

// beginning reads up to n bytes of a file; none, when it does not exist.
func beginning(path string, n int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: in the folder of this test
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, n))
}

// copyFolder copies the files of a data folder to a new one.
func copyFolder(from, to string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(to, 0o700); err != nil {
		return err
	}
	for _, e := range entries {
		content, err := os.ReadFile(filepath.Join(from, e.Name())) //nolint:gosec // G304: in the folder of this test
		if err == nil {
			err = os.WriteFile(filepath.Join(to, e.Name()), content, 0o600) //nolint:gosec // G703: in the folder of this test
		}
		if err != nil {
			return fmt.Errorf("copy the data folder: %w", err)
		}
	}
	return nil
}

// unfinishedFiles returns the files that only an interrupted start leaves behind.
func unfinishedFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	var out []string
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			out = append(out, e.Name())
		}
	}
	return out, err
}
