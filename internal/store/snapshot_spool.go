package store

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"sync"
)

const (
	snapshotTmpDir         = "tmp"
	snapshotSpoolBufSize   = 64 << 10
	snapshotSpoolAADPrefix = "udns-snap-spool-v1:"
)

// snapshotSpoolName matches encrypted P2P/backup staging files left behind in data_dir/tmp
// by a previous process crash. Because each file's AES-256-GCM key lived only in memory,
// any leftover matching this pattern is permanently undecryptable and safe to remove at startup.
var snapshotSpoolName = regexp.MustCompile(`^snapshot-[0-9a-f]{32}` + regexp.QuoteMeta(tmpSuffix) + `$`)

// SnapshotSpool stages P2P snapshot chunks (outbound and inbound) on disk inside data_dir/tmp
// encrypted with a per-transfer ephemeral AES-256-GCM key held only in memory.
// This keeps memory O(1 chunk) while preventing any plaintext secrets (DNSSEC private keys,
// TSIG keys, password hashes) from touching disk (D-0035, D-0064).
// Close removes the temporary file and wipes the ephemeral cipher state.
type SnapshotSpool struct {
	mu          sync.Mutex
	sub         *os.Root
	name        string
	file        *os.File
	bw          *bufio.Writer
	aead        cipher.AEAD
	noncePrefix [4]byte
	count       int
	wireBytes   int64
	sealed      bool
	failed      bool
	closed      bool
}

// NewSnapshotSpool creates a private 0600 encrypted staging file inside data_dir/tmp
// for streaming snapshot chunks. The caller must always call Close on completion or error.
func (s *Store) NewSnapshotSpool() (*SnapshotSpool, error) {
	if s == nil || s.dir == nil || s.dir.root == nil {
		return nil, fmt.Errorf("%w: store is not open", ErrSnapshot)
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, ErrClosed
	}

	info, err := s.dir.root.Lstat(snapshotTmpDir)
	if errors.Is(err, fs.ErrNotExist) {
		if mkErr := s.dir.root.Mkdir(snapshotTmpDir, 0o700); mkErr != nil && !errors.Is(mkErr, fs.ErrExist) {
			return nil, fileError("create snapshot tmp folder", mkErr)
		}
		info, err = s.dir.root.Lstat(snapshotTmpDir)
	}
	if err != nil {
		return nil, fileError("inspect snapshot tmp folder", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s is not a directory", ErrIO, snapshotTmpDir)
	}

	sub, err := s.dir.root.OpenRoot(snapshotTmpDir)
	if err != nil {
		return nil, fileError("open snapshot tmp folder", err)
	}

	var nameRand [16]byte
	_, _ = rand.Read(nameRand[:])
	name := "snapshot-" + hex.EncodeToString(nameRand[:]) + tmpSuffix

	f, err := sub.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		_ = sub.Close()
		return nil, fileError("create snapshot staging file", err)
	}

	aead, err := newSpoolAEAD()
	if err != nil {
		_ = f.Close()
		_ = sub.Remove(name)
		_ = sub.Close()
		return nil, err
	}

	var noncePrefix [4]byte
	_, _ = rand.Read(noncePrefix[:])

	return &SnapshotSpool{
		sub:         sub,
		name:        name,
		file:        f,
		bw:          bufio.NewWriterSize(f, snapshotSpoolBufSize),
		aead:        aead,
		noncePrefix: noncePrefix,
	}, nil
}

func newSpoolAEAD() (cipher.AEAD, error) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w: init staging cipher: %w", ErrSnapshot, err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: init staging AEAD: %w", ErrSnapshot, err)
	}
	return aead, nil
}

func (sp *SnapshotSpool) frameNonce(seq int) [12]byte {
	var nonce [12]byte
	copy(nonce[:4], sp.noncePrefix[:])
	binary.BigEndian.PutUint64(nonce[4:], uint64(seq)) //nolint:gosec // G115: seq >= 0
	return nonce
}

func snapshotSpoolAAD(seq int) [len(snapshotSpoolAADPrefix) + 8]byte {
	var aad [len(snapshotSpoolAADPrefix) + 8]byte
	copy(aad[:], snapshotSpoolAADPrefix)
	binary.BigEndian.PutUint64(aad[len(snapshotSpoolAADPrefix):], uint64(seq)) //nolint:gosec // G115: seq >= 0
	return aad
}

// WriteWire encrypts and appends a raw wire snapshot JSON payload to the staging file.
// Once a write fails or Each/EachWire has started reading, further writes are refused to
// prevent nonce reuse or stream corruption.
func (sp *SnapshotSpool) WriteWire(raw []byte) error {
	if len(raw) == 0 || len(raw) > MaxWireMessageSize {
		return fmt.Errorf("%w: wire snapshot chunk size %d out of range", ErrSnapshot, len(raw))
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.closed {
		return fmt.Errorf("%w: snapshot spool is closed", ErrSnapshot)
	}
	if sp.failed {
		return fmt.Errorf("%w: snapshot spool failed on previous write", ErrSnapshot)
	}
	if sp.sealed {
		return fmt.Errorf("%w: snapshot spool is already sealed for reading", ErrSnapshot)
	}

	seq := sp.count
	nonce := sp.frameNonce(seq)
	aad := snapshotSpoolAAD(seq)
	ct := sp.aead.Seal(nil, nonce[:], raw, aad[:])

	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ct))) //nolint:gosec // G115: ct <= MaxWireMessageSize + GCM overhead
	if _, err := sp.bw.Write(lenBuf[:]); err != nil {
		sp.failed = true
		return fileError("write snapshot staging header", err)
	}
	if _, err := sp.bw.Write(ct); err != nil {
		sp.failed = true
		return fileError("write snapshot staging frame", err)
	}
	sp.count++
	sp.wireBytes += int64(len(raw))
	return nil
}

// Append marshals chunk to wire JSON, encrypts it into the staging file, and wipes the temporary buffer.
func (sp *SnapshotSpool) Append(chunk SnapshotChunk) error {
	raw, err := MarshalWireSnapshot(chunk)
	if err != nil {
		return err
	}
	defer clear(raw)
	return sp.WriteWire(raw)
}

// Count returns the number of staged snapshot chunks.
func (sp *SnapshotSpool) Count() int {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	return sp.count
}

// WireBytes returns the cumulative uncompressed wire JSON size of all staged chunks.
func (sp *SnapshotSpool) WireBytes() int64 {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	return sp.wireBytes
}

// FileName returns the base name of the staging file inside data_dir/tmp (for diagnostics/tests).
func (sp *SnapshotSpool) FileName() string {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	return sp.name
}

// EachWire streams all staged wire JSON payloads sequentially from disk, decrypting one
// frame at a time into a reusable buffer passed to fn and zeroing the buffer immediately
// after fn returns (whether fn succeeds, fails, or panics). Callers must not retain raw
// after fn returns. Calling EachWire seals the spool against further writes.
func (sp *SnapshotSpool) EachWire(fn func(raw []byte) error) error {
	if sp == nil {
		return fmt.Errorf("%w: snapshot spool is nil", ErrSnapshot)
	}
	if fn == nil {
		return fmt.Errorf("%w: callback is nil", ErrSnapshot)
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.closed {
		return fmt.Errorf("%w: snapshot spool is closed", ErrSnapshot)
	}
	if sp.failed {
		return fmt.Errorf("%w: snapshot spool failed on previous write", ErrSnapshot)
	}
	if !sp.sealed {
		if err := sp.bw.Flush(); err != nil {
			sp.failed = true
			return fileError("flush snapshot staging file", err)
		}
		sp.sealed = true
	}
	if _, err := sp.file.Seek(0, io.SeekStart); err != nil {
		return fileError("rewind snapshot staging file", err)
	}

	br := bufio.NewReaderSize(sp.file, snapshotSpoolBufSize)
	maxCT := MaxWireMessageSize + sp.aead.Overhead()
	var lenBuf [4]byte
	var ctBuf []byte
	var plainBuf []byte
	defer func() {
		clear(plainBuf[:cap(plainBuf)])
	}()

	for i := range sp.count {
		if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
			return fmt.Errorf("%w: read staged chunk %d header: %w", ErrSnapshot, i, err)
		}
		ctLen := int(binary.BigEndian.Uint32(lenBuf[:]))
		if ctLen <= sp.aead.Overhead() || ctLen > maxCT {
			return fmt.Errorf("%w: staged chunk %d invalid ciphertext size %d", ErrSnapshot, i, ctLen)
		}
		if cap(ctBuf) < ctLen {
			ctBuf = make([]byte, ctLen)
		} else {
			ctBuf = ctBuf[:ctLen]
		}
		if _, err := io.ReadFull(br, ctBuf); err != nil {
			return fmt.Errorf("%w: read staged chunk %d body: %w", ErrSnapshot, i, err)
		}
		nonce := sp.frameNonce(i)
		aad := snapshotSpoolAAD(i)
		plain, err := sp.aead.Open(plainBuf[:0], nonce[:], ctBuf, aad[:])
		if err != nil {
			return fmt.Errorf("%w: decrypt staged chunk %d: %w", ErrSnapshot, i, err)
		}
		plainBuf = plain

		callErr := fn(plain)
		clear(plain)
		if callErr != nil {
			return callErr
		}
	}
	return nil
}

// Each streams all staged chunks sequentially from disk, decrypting and decoding one chunk
// at a time and wiping each chunk's decrypted Private bytes after fn returns (including on
// panic). Calling Each seals the spool against further writes.
func (sp *SnapshotSpool) Each(fn func(SnapshotChunk) error) error {
	if fn == nil {
		return fmt.Errorf("%w: callback is nil", ErrSnapshot)
	}
	i := 0
	return sp.EachWire(func(raw []byte) error {
		chunk, err := UnmarshalWireSnapshot(raw)
		clear(raw)
		if err != nil {
			return fmt.Errorf("%w: decode staged chunk %d: %w", ErrSnapshot, i, err)
		}
		defer clearSnapshotChunkPrivate(&chunk)
		i++
		return fn(chunk)
	})
}

// cleanSnapshotSpools removes orphaned encrypted staging files in data_dir/tmp left behind
// by a previous crashed process. Because openFolder holds an exclusive flock on data_dir,
// no live process can own these files during Store.Open.
func (s *Store) cleanSnapshotSpools() {
	info, err := s.dir.root.Lstat(snapshotTmpDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return
	}
	sub, err := s.dir.root.OpenRoot(snapshotTmpDir)
	if err != nil {
		return
	}
	defer func() { _ = sub.Close() }()

	entries, err := fs.ReadDir(sub.FS(), ".")
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !snapshotSpoolName.MatchString(entry.Name()) {
			continue
		}
		if err := sub.Remove(entry.Name()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.warn("could not remove leftover snapshot staging file %s: %v", entry.Name(), err)
		}
	}
}

// Close closes and removes the staging file and wipes all ephemeral key state.
// Calling Close more than once is safe and returns nil.
func (sp *SnapshotSpool) Close() error {
	if sp == nil {
		return nil
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.closed {
		return nil
	}
	sp.closed = true
	sp.bw = nil
	sp.aead = nil
	clear(sp.noncePrefix[:])

	var errs []error
	if sp.file != nil {
		if err := sp.file.Close(); err != nil {
			errs = append(errs, fileError("close snapshot staging file", err))
		}
		sp.file = nil
	}
	if sp.sub != nil {
		if sp.name != "" {
			if err := sp.sub.Remove(sp.name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, fileError("remove snapshot staging file", err))
			}
		}
		if err := sp.sub.Close(); err != nil {
			errs = append(errs, fileError("close snapshot tmp folder", err))
		}
		sp.sub = nil
	}
	return errors.Join(errs...)
}
