package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// KeySize is the required byte length of backup.key (AES-256, specs/015).
	KeySize = 32

	// FormatVersion is the current backup file format version (D-0053).
	FormatVersion uint16 = 1

	// NonceSize is the AES-256-GCM nonce length in bytes.
	NonceSize = 12

	// headerMagic identifies udns-server backup files.
	headerMagic = "UDNSBAK\x00"

	// fixedHeaderSize is magic(8) + format_version(2) + schema_version(4) +
	// created_at_ms(8) + nonce(12) + server_name_len(2).
	fixedHeaderSize = 8 + 2 + 4 + 8 + NonceSize + 2

	maxServerNameLen = 255
	maxChunkCount    = 1 << 20 // 1M chunks safety cap

	// Default safety limits against oversized files and zip bombs (aligned with sync.maxSnapshotBytes).
	defaultMaxFileSize         int64 = 128 << 20 // 128 MiB encrypted file cap
	defaultMaxDecompressedSize int64 = 128 << 20 // 128 MiB decompressed payload cap
)

// Test-overridable limits; default to production safety caps.
var (
	maxBackupFileSize         = defaultMaxFileSize
	maxBackupDecompressedSize = defaultMaxDecompressedSize
)

// Header holds the authenticated metadata stored at the start of every backup file.
// The exact encoded header bytes are passed as AAD to AES-256-GCM.
type Header struct {
	FormatVersion uint16
	SchemaVersion uint32
	CreatedAt     time.Time
	Nonce         [NonceSize]byte
	ServerName    string
}

// VerifyResult summarizes a verified backup file without modifying anything on disk.
type VerifyResult struct {
	FormatVersion uint16    `json:"format_version"`
	SchemaVersion uint32    `json:"schema_version"`
	CreatedAt     time.Time `json:"created_at"`
	ServerName    string    `json:"server_name"`
	SizeBytes     int64     `json:"size_bytes"`
	ChunkCount    int       `json:"chunk_count"`
	Zones         int       `json:"zones"`
	RRsets        int       `json:"rrsets"`
	Accounts      int       `json:"accounts"`
	Batches       int       `json:"batches"`
}

// DecodedBackup holds the authenticated header, summary, and decoded snapshot chunks.
type DecodedBackup struct {
	Header Header
	Info   VerifyResult
	Chunks []store.SnapshotChunk
}

// validateKey checks that key is exactly 32 bytes.
func validateKey(key []byte) error {
	if len(key) == 0 {
		return ErrKeyMissing
	}
	if len(key) != KeySize {
		return ErrInvalidKey
	}
	return nil
}

// encodeHeader serializes h into the fixed binary header format used as AAD.
func encodeHeader(h Header) ([]byte, error) {
	if h.FormatVersion == 0 {
		return nil, fmt.Errorf("%w: format version is zero", ErrInvalidFormat)
	}
	if h.SchemaVersion == 0 {
		return nil, fmt.Errorf("%w: schema version is zero", ErrInvalidFormat)
	}
	if len(h.ServerName) > maxServerNameLen || !utf8.ValidString(h.ServerName) {
		return nil, fmt.Errorf("%w: invalid server name", ErrInvalidFormat)
	}
	buf := make([]byte, 0, fixedHeaderSize+len(h.ServerName))
	buf = append(buf, headerMagic...)
	buf = binary.BigEndian.AppendUint16(buf, h.FormatVersion)
	buf = binary.BigEndian.AppendUint32(buf, h.SchemaVersion)
	buf = binary.BigEndian.AppendUint64(buf, uint64(h.CreatedAt.UTC().UnixMilli()))
	buf = append(buf, h.Nonce[:]...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(h.ServerName))) //nolint:gosec // G115: bounded by maxServerNameLen (255)
	buf = append(buf, h.ServerName...)
	return buf, nil
}

// parseHeader decodes the fixed header from data and validates format and schema compatibility
// against maxSchemaVersion. It returns the header and the exact header slice (AAD).
func parseHeader(data []byte, maxSchemaVersion uint32) (Header, []byte, error) {
	if len(data) < fixedHeaderSize {
		return Header{}, nil, fmt.Errorf("%w: file is shorter than backup header", ErrInvalidFormat)
	}
	if string(data[:len(headerMagic)]) != headerMagic {
		return Header{}, nil, fmt.Errorf("%w: invalid magic bytes", ErrInvalidFormat)
	}
	formatVer := binary.BigEndian.Uint16(data[8:10])
	if formatVer == 0 || formatVer > FormatVersion {
		return Header{}, nil, fmt.Errorf("%w: got %d, supported up to %d", ErrUnsupportedFormat, formatVer, FormatVersion)
	}
	schemaVer := binary.BigEndian.Uint32(data[10:14])
	if schemaVer == 0 {
		return Header{}, nil, fmt.Errorf("%w: schema version is zero", ErrInvalidFormat)
	}
	if maxSchemaVersion > 0 && schemaVer > maxSchemaVersion {
		return Header{}, nil, fmt.Errorf("%w: backup schema %d > supported schema %d", ErrNewerSchema, schemaVer, maxSchemaVersion)
	}
	createdMs := int64(binary.BigEndian.Uint64(data[14:22])) //nolint:gosec // G115: bit-preserving decode matching encodeHeader
	var nonce [NonceSize]byte
	copy(nonce[:], data[22:34])
	nameLen := int(binary.BigEndian.Uint16(data[34:36]))
	if nameLen > maxServerNameLen || len(data) < fixedHeaderSize+nameLen {
		return Header{}, nil, fmt.Errorf("%w: truncated server name", ErrInvalidFormat)
	}
	serverName := string(data[fixedHeaderSize : fixedHeaderSize+nameLen])
	if !utf8.ValidString(serverName) {
		return Header{}, nil, fmt.Errorf("%w: server name is not valid UTF-8", ErrInvalidFormat)
	}
	headerBytes := data[:fixedHeaderSize+nameLen]
	return Header{
		FormatVersion: formatVer,
		SchemaVersion: schemaVer,
		CreatedAt:     time.UnixMilli(createdMs).UTC(),
		Nonce:         nonce,
		ServerName:    serverName,
	}, headerBytes, nil
}

// limitedPayloadReader wraps r and returns ErrPayloadTooLarge as soon as more than
// limit bytes are produced, allowing streaming decompression without buffering the full payload.
type limitedPayloadReader struct {
	r         io.Reader
	remaining int64
	limit     int64
	exceeded  bool
}

func newLimitedPayloadReader(r io.Reader, limit int64) *limitedPayloadReader {
	return &limitedPayloadReader{r: r, remaining: limit, limit: limit}
}

func (l *limitedPayloadReader) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, fmt.Errorf("%w: decompressed backup exceeds %d bytes", ErrPayloadTooLarge, l.limit)
	}
	if l.remaining <= 0 {
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 {
			l.exceeded = true
			return 0, fmt.Errorf("%w: decompressed backup exceeds %d bytes", ErrPayloadTooLarge, l.limit)
		}
		if err != nil {
			return 0, err
		}
		return 0, nil
	}
	maxRead := int64(len(p))
	if maxRead > l.remaining {
		maxRead = l.remaining
	}
	n, err := l.r.Read(p[:maxRead])
	l.remaining -= int64(n)
	return n, err
}

// encodeChunksTo streams framed snapshot chunks as [uint32 count][uint32 len][wire JSON]...
// directly into w without buffering the full uncompressed payload in memory.
func encodeChunksTo(w io.Writer, chunks []store.SnapshotChunk) error {
	if len(chunks) == 0 {
		return fmt.Errorf("%w: snapshot has no chunks", ErrCorruptPayload)
	}
	if len(chunks) > maxChunkCount {
		return fmt.Errorf("%w: too many snapshot chunks", ErrPayloadTooLarge)
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(chunks))) //nolint:gosec // G115: bounded by maxChunkCount
	if _, err := w.Write(lenBuf[:]); err != nil {
		return fmt.Errorf("backup: compress payload: %w", err)
	}
	for i, c := range chunks {
		raw, err := store.MarshalWireSnapshot(c)
		if err != nil {
			return fmt.Errorf("backup: marshal snapshot chunk %d: %w", i, err)
		}
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(raw))) //nolint:gosec // G115: bounded by store.MaxWireMessageSize (4 MiB)
		_, werr := w.Write(lenBuf[:])
		if werr == nil {
			_, werr = w.Write(raw)
		}
		clear(raw)
		if werr != nil {
			return fmt.Errorf("backup: compress payload: %w", werr)
		}
	}
	return nil
}

// encodeChunks frames snapshot chunks as [uint32 count][uint32 len][wire JSON]...
func encodeChunks(chunks []store.SnapshotChunk) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeChunksTo(&buf, chunks); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decodeChunks parses framed wire snapshot chunks from a byte slice.
func decodeChunks(payload []byte) ([]store.SnapshotChunk, VerifyResult, error) {
	return decodeChunksFrom(bytes.NewReader(payload), int64(len(payload)))
}

// decodeChunksFrom streams framed wire snapshot chunks from r and validates structural
// integrity without buffering the full uncompressed payload in memory.
// When knownLen >= 0, a pre-allocation guard validates chunk count against remaining size.
func decodeChunksFrom(r io.Reader, knownLen int64) ([]store.SnapshotChunk, VerifyResult, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		if errors.Is(err, ErrPayloadTooLarge) {
			return nil, VerifyResult{}, err
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, VerifyResult{}, fmt.Errorf("%w: truncated chunk count", ErrCorruptPayload)
		}
		return nil, VerifyResult{}, fmt.Errorf("%w: decompress failed: %w", ErrCorruptPayload, err)
	}
	rawCount := binary.BigEndian.Uint32(lenBuf[:])
	if rawCount == 0 {
		return nil, VerifyResult{}, fmt.Errorf("%w: snapshot contains zero chunks", ErrCorruptPayload)
	}
	if rawCount > maxChunkCount {
		return nil, VerifyResult{}, fmt.Errorf("%w: chunk count %d exceeds limit", ErrPayloadTooLarge, rawCount)
	}
	count := int(rawCount)
	if knownLen >= 0 && int64(count) > (knownLen-4)/4 {
		return nil, VerifyResult{}, fmt.Errorf("%w: chunk count %d exceeds remaining payload size", ErrCorruptPayload, count)
	}
	chunks := make([]store.SnapshotChunk, 0, min(count, 64))
	var summary VerifyResult
	summary.ChunkCount = count
	seenItems := make(map[store.Key]struct{})
	seenRRsets := make(map[store.Key]struct{})

	var frameBuf bytes.Buffer
	defer func() {
		clear(frameBuf.Bytes())
	}()

	for i := range count {
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			if errors.Is(err, ErrPayloadTooLarge) {
				return nil, VerifyResult{}, err
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, VerifyResult{}, fmt.Errorf("%w: truncated length for chunk %d", ErrCorruptPayload, i)
			}
			return nil, VerifyResult{}, fmt.Errorf("%w: decompress failed: %w", ErrCorruptPayload, err)
		}
		frameLen := int(binary.BigEndian.Uint32(lenBuf[:]))
		if frameLen <= 0 || frameLen > store.MaxWireMessageSize {
			return nil, VerifyResult{}, fmt.Errorf("%w: invalid chunk %d length %d", ErrCorruptPayload, i, frameLen)
		}
		frameBuf.Reset()
		if _, err := io.CopyN(&frameBuf, r, int64(frameLen)); err != nil {
			if errors.Is(err, ErrPayloadTooLarge) {
				return nil, VerifyResult{}, err
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, VerifyResult{}, fmt.Errorf("%w: truncated body for chunk %d", ErrCorruptPayload, i)
			}
			return nil, VerifyResult{}, fmt.Errorf("%w: decompress failed: %w", ErrCorruptPayload, err)
		}

		chunk, err := store.UnmarshalWireSnapshot(frameBuf.Bytes())
		clear(frameBuf.Bytes())
		if err != nil {
			return nil, VerifyResult{}, fmt.Errorf("%w: chunk %d: %w", ErrCorruptPayload, i, err)
		}
		if chunk.Seq != i {
			return nil, VerifyResult{}, fmt.Errorf("%w: chunk %d has sequence %d", ErrCorruptPayload, i, chunk.Seq)
		}
		if chunk.Start != (i == 0) {
			return nil, VerifyResult{}, fmt.Errorf("%w: chunk %d has invalid start flag", ErrCorruptPayload, i)
		}
		if chunk.End != (i == count-1) {
			return nil, VerifyResult{}, fmt.Errorf("%w: chunk %d has invalid end flag", ErrCorruptPayload, i)
		}
		if i > 0 && (!chunk.Clock.IsZero() || len(chunk.Received) > 0) {
			return nil, VerifyResult{}, fmt.Errorf("%w: chunk %d unexpectedly carries header metadata", ErrCorruptPayload, i)
		}
		for _, it := range chunk.Items {
			k := store.Key{
				Kind:    it.Key.Kind,
				Zone:    it.Key.Zone.Lower(),
				View:    it.Key.View,
				Name:    it.Key.Name.Lower(),
				Type:    it.Key.Type,
				Account: it.Key.Account,
				ID:      it.Key.ID,
			}
			if _, dup := seenItems[k]; dup {
				return nil, VerifyResult{}, fmt.Errorf("%w: duplicate item %s", ErrCorruptPayload, k)
			}
			seenItems[k] = struct{}{}
			if !it.Value.IsZero() {
				switch it.Key.Kind {
				case store.KindZone:
					summary.Zones++
				case store.KindAccount:
					summary.Accounts++
				}
			}
		}
		for _, rr := range chunk.RRsets {
			k := store.Key{
				Kind: rr.Key.Kind,
				Zone: rr.Key.Zone.Lower(),
				View: rr.Key.View,
				Name: rr.Key.Name.Lower(),
				Type: rr.Key.Type,
			}
			if _, dup := seenRRsets[k]; dup {
				return nil, VerifyResult{}, fmt.Errorf("%w: duplicate rrset %s", ErrCorruptPayload, k)
			}
			seenRRsets[k] = struct{}{}
			if !rr.Value.IsZero() {
				summary.RRsets++
			}
		}
		summary.Batches += len(chunk.Batches)
		chunks = append(chunks, chunk)
	}
	var trailing [1]byte
	n, err := io.ReadFull(r, trailing[:])
	if errors.Is(err, ErrPayloadTooLarge) {
		return nil, VerifyResult{}, err
	}
	if n > 0 {
		return nil, VerifyResult{}, fmt.Errorf("%w: unexpected trailing bytes", ErrCorruptPayload)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, VerifyResult{}, fmt.Errorf("%w: decompress failed: %w", ErrCorruptPayload, err)
	}
	return chunks, summary, nil
}

func currentSchemaVersion() uint32 {
	v := store.SchemaVersion()
	if v <= 0 || v > math.MaxUint32 {
		return 0
	}
	return uint32(v)
}

// CreateBytes exports a consistent snapshot from st, compresses it with gzip,
// and encrypts it with AES-256-GCM using key and the fixed header as AAD.
func CreateBytes(ctx context.Context, st *store.Store, serverName string, key []byte, now time.Time) ([]byte, Header, error) {
	if st == nil {
		return nil, Header{}, errors.New("backup: store is nil")
	}
	if err := validateKey(key); err != nil {
		return nil, Header{}, err
	}
	var chunks []store.SnapshotChunk
	if err := st.ExportSnapshot(ctx, func(c store.SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	}); err != nil {
		return nil, Header{}, fmt.Errorf("backup: export snapshot: %w", err)
	}
	schemaVer := currentSchemaVersion()
	if schemaVer == 0 {
		return nil, Header{}, fmt.Errorf("%w: invalid store schema version %d", ErrInvalidFormat, store.SchemaVersion())
	}
	return sealBackup(chunks, FormatVersion, schemaVer, serverName, key, now)
}

// truncateUTF8 returns the longest valid UTF-8 prefix of s whose byte length does not exceed maxBytes.
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		n = i
	}
	return s[:n]
}

// sealBackup compresses and encrypts chunks with the given header versions.
func sealBackup(chunks []store.SnapshotChunk, formatVer uint16, schemaVer uint32, serverName string, key []byte, now time.Time) ([]byte, Header, error) {
	if err := validateKey(key); err != nil {
		return nil, Header{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	serverName = truncateUTF8(serverName, maxServerNameLen)

	var gzBuf bytes.Buffer
	defer func() {
		clear(gzBuf.Bytes())
	}()
	gz := gzip.NewWriter(&gzBuf)
	gz.ModTime = now.Truncate(time.Second)
	if err := encodeChunksTo(gz, chunks); err != nil {
		_ = gz.Close()
		return nil, Header{}, err
	}
	if err := gz.Close(); err != nil {
		return nil, Header{}, fmt.Errorf("backup: finish gzip stream: %w", err)
	}

	var nonce [NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, Header{}, fmt.Errorf("backup: generate nonce: %w", err)
	}
	hdr := Header{
		FormatVersion: formatVer,
		SchemaVersion: schemaVer,
		CreatedAt:     now.Truncate(time.Millisecond),
		Nonce:         nonce,
		ServerName:    serverName,
	}
	aad, err := encodeHeader(hdr)
	if err != nil {
		return nil, Header{}, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, Header{}, fmt.Errorf("backup: init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, Header{}, fmt.Errorf("backup: init GCM: %w", err)
	}

	out := make([]byte, len(aad), len(aad)+gzBuf.Len()+gcm.Overhead())
	copy(out, aad)
	out = gcm.Seal(out, nonce[:], gzBuf.Bytes(), aad)
	return out, hdr, nil
}

// ClearDecodedBackup zeroes all decrypted secret byte slices (DNSSEC private keys and TSIG
// secrets) held inside decoded snapshot chunks (F17, specs/003, specs/006, specs/007, D-0064).
func ClearDecodedBackup(d *DecodedBackup) {
	if d == nil {
		return
	}
	for i := range d.Chunks {
		c := &d.Chunks[i]
		for j := range c.Items {
			clear(c.Items[j].Private)
			c.Items[j].Private = nil
		}
		for j := range c.Reserve {
			clear(c.Reserve[j].Private)
			c.Reserve[j].Private = nil
		}
		for j := range c.Batches {
			for k := range c.Batches[j].Changes {
				clear(c.Batches[j].Changes[k].Private)
				c.Batches[j].Changes[k].Private = nil
			}
		}
	}
}

// VerifyBytes validates an in-memory backup blob without writing anything to disk.
func VerifyBytes(data, key []byte) (*VerifyResult, error) {
	decoded, err := decodeBackupBytes(data, key, currentSchemaVersion())
	if err != nil {
		return nil, err
	}
	defer ClearDecodedBackup(decoded)
	info := decoded.Info
	return &info, nil
}

// ReadBackupBytes verifies, decrypts, decompresses, and decodes an in-memory backup blob.
func ReadBackupBytes(data, key []byte) (*DecodedBackup, error) {
	return decodeBackupBytes(data, key, currentSchemaVersion())
}

func decodeBackupBytes(data, key []byte, maxSchemaVersion uint32) (*DecodedBackup, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBackupFileSize {
		return nil, fmt.Errorf("%w: backup exceeds %d bytes", ErrPayloadTooLarge, maxBackupFileSize)
	}
	hdr, aad, err := parseHeader(data, maxSchemaVersion)
	if err != nil {
		return nil, err
	}
	ciphertext := data[len(aad):]

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("backup: init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("backup: init GCM: %w", err)
	}
	if len(ciphertext) < gcm.Overhead() {
		return nil, fmt.Errorf("%w: truncated ciphertext", ErrAuthFailed)
	}

	compressed, err := gcm.Open(nil, hdr.Nonce[:], ciphertext, aad)
	if err != nil {
		return nil, ErrAuthFailed
	}
	defer func() {
		clear(compressed)
		compressed = nil
	}()

	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid gzip header: %w", ErrCorruptPayload, err)
	}
	defer func() { _ = gz.Close() }()

	// Guard against zip bombs with a strict streaming decompression limit.
	lr := newLimitedPayloadReader(gz, maxBackupDecompressedSize)
	chunks, summary, err := decodeChunksFrom(lr, -1)
	if err != nil {
		if errors.Is(err, ErrCorruptPayload) && !lr.exceeded {
			if _, drainErr := io.Copy(io.Discard, lr); errors.Is(drainErr, ErrPayloadTooLarge) {
				return nil, drainErr
			}
		}
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("%w: gzip checksum verification failed: %w", ErrCorruptPayload, err)
	}
	clear(compressed)
	compressed = nil
	summary.FormatVersion = hdr.FormatVersion
	summary.SchemaVersion = hdr.SchemaVersion
	summary.CreatedAt = hdr.CreatedAt
	summary.ServerName = hdr.ServerName
	summary.SizeBytes = int64(len(data))

	return &DecodedBackup{
		Header: hdr,
		Info:   summary,
		Chunks: chunks,
	}, nil
}

// Verify reads and fully validates the backup file at path using key without writing
// anything to disk (specs/015:60). Any 1-bit modification or wrong key fails immediately.
func Verify(path string, key []byte) (*VerifyResult, error) {
	decoded, err := ReadBackup(path, key)
	if err != nil {
		return nil, err
	}
	defer ClearDecodedBackup(decoded)
	info := decoded.Info
	return &info, nil
}

// ReadBackup reads, verifies, decrypts, and decodes the backup file at path.
func ReadBackup(path string, key []byte) (*DecodedBackup, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	data, err := readBackupFile(path)
	if err != nil {
		return nil, err
	}
	return ReadBackupBytes(data, key)
}

// openRegularNoFollow opens a regular non-symlink file for reading without blocking on FIFOs.
// It pre-checks os.Lstat before opening with O_NOFOLLOW and re-verifies f.Stat().IsRegular()
// and os.SameFile after opening to prevent symlink or non-regular file swaps.
func openRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	pre, err := os.Lstat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("backup: open %s: %w", path, err)
	}
	if pre.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("backup: open %s: %w", path, ErrSymlink)
	}
	if !pre.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalidFormat, path)
	}
	//nolint:gosec // G304: path is the operator-supplied or managed backup file path; O_NOFOLLOW rejects symlinks
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, fmt.Errorf("backup: open %s: %w", path, ErrSymlink)
		}
		return nil, nil, fmt.Errorf("backup: open %s: %w", path, err)
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("backup: stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || !os.SameFile(pre, info) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalidFormat, path)
	}
	return f, info, nil
}

// readBackupFile reads a regular non-symlink backup file bounded by maxBackupFileSize.
func readBackupFile(path string) ([]byte, error) {
	f, info, err := openRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	if info.Size() > maxBackupFileSize {
		return nil, fmt.Errorf("%w: file size %d exceeds %d bytes", ErrPayloadTooLarge, info.Size(), maxBackupFileSize)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBackupFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("backup: read %s: %w", path, err)
	}
	if int64(len(data)) > maxBackupFileSize {
		return nil, fmt.Errorf("%w: file exceeds %d bytes", ErrPayloadTooLarge, maxBackupFileSize)
	}
	return data, nil
}

// readBackupHeader reads only the unencrypted header prefix of a backup file.
func readBackupHeader(path string) (Header, error) {
	f, _, err := openRegularNoFollow(path)
	if err != nil {
		return Header{}, err
	}
	defer func() { _ = f.Close() }()

	var buf [fixedHeaderSize + maxServerNameLen]byte
	n, err := io.ReadFull(f, buf[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return Header{}, err
	}
	hdr, _, err := parseHeader(buf[:n], 0)
	return hdr, err
}
