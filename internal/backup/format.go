package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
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

	// Optional test hook invoked on each chunk emitted during CreateBytes; nil in production.
	createBytesOnChunk func(seq int)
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
	FormatVersion    uint16    `json:"format_version"`
	SchemaVersion    uint32    `json:"schema_version"`
	CreatedAt        time.Time `json:"created_at"`
	ServerName       string    `json:"server_name"`
	SizeBytes        int64     `json:"size_bytes"`
	ChunkCount       int       `json:"chunk_count"`
	Zones            int       `json:"zones"`
	RRsets           int       `json:"rrsets"`
	RecordGroups     int       `json:"record_groups,omitempty"`
	GroupRRsets      int       `json:"group_rrsets,omitempty"`
	Tenants          int       `json:"tenants,omitempty"`
	GenerateRules    int       `json:"generate_rules,omitempty"`
	ManagedKeys      int       `json:"managed_keys,omitempty"`
	ZoneCertificates int       `json:"zone_certificates,omitempty"`
	ZoneCertAccounts int       `json:"zone_cert_accounts,omitempty"`
	Accounts         int       `json:"accounts"`
	Batches          int       `json:"batches"`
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

// limitedCountWriter wraps w and returns ErrPayloadTooLarge before writing more
// than limit total bytes, keeping backup creation aligned with decodeBackupBytes.
type limitedCountWriter struct {
	w       io.Writer
	written int64
	limit   int64
}

func (l *limitedCountWriter) Write(p []byte) (int, error) {
	if l.limit < 0 || int64(len(p)) > l.limit-l.written {
		return 0, fmt.Errorf("%w: decompressed backup exceeds %d bytes", ErrPayloadTooLarge, l.limit)
	}
	n, err := l.w.Write(p)
	l.written += int64(n)
	return n, err
}

// cappedBuffer accumulates bytes up to maxLen within a backing slice capped at maxCap,
// avoiding buffer-doubling spikes above maxCap (e.g. 128 MiB -> 256 MiB) and zeroing
// discarded backing arrays whenever growth reallocates (D-0064).
type cappedBuffer struct {
	buf    []byte
	maxLen int64
	maxCap int64
	limit  int64
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	need := int64(len(b.buf)) + int64(len(p))
	if need > b.maxLen {
		return 0, fmt.Errorf("%w: sealed backup exceeds %d bytes", ErrPayloadTooLarge, b.limit)
	}
	if need > int64(cap(b.buf)) {
		newCap := int64(cap(b.buf)) * 2
		if newCap < 4096 {
			newCap = 4096
		}
		if newCap < need {
			newCap = need
		}
		if newCap > b.maxCap {
			newCap = b.maxCap
		}
		next := make([]byte, len(b.buf), int(newCap))
		copy(next, b.buf)
		clear(b.buf[:cap(b.buf)])
		b.buf = next
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *cappedBuffer) growTail(extra int) error {
	need := int64(len(b.buf)) + int64(extra)
	if need > b.maxCap {
		return fmt.Errorf("%w: sealed backup %d bytes exceeds %d bytes", ErrPayloadTooLarge, need, b.limit)
	}
	if need <= int64(cap(b.buf)) {
		return nil
	}
	next := make([]byte, len(b.buf), int(need))
	copy(next, b.buf)
	clear(b.buf[:cap(b.buf)])
	b.buf = next
	return nil
}

func (b *cappedBuffer) clear() {
	clear(b.buf[:cap(b.buf)])
	b.buf = nil
}

// encodeSpoolTo streams framed wire snapshot chunks from spool as
// [uint32 count][uint32 len][wire JSON]... directly into w without buffering the full
// uncompressed payload or decoded structs in memory.
func encodeSpoolTo(w io.Writer, spool *store.SnapshotSpool) error {
	if spool == nil {
		return fmt.Errorf("%w: snapshot spool is nil", ErrCorruptPayload)
	}
	count := spool.Count()
	if count == 0 {
		return fmt.Errorf("%w: snapshot has no chunks", ErrCorruptPayload)
	}
	if count > maxChunkCount {
		return fmt.Errorf("%w: too many snapshot chunks", ErrPayloadTooLarge)
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(count)) //nolint:gosec // G115: bounded by maxChunkCount
	if _, err := w.Write(lenBuf[:]); err != nil {
		return fmt.Errorf("backup: compress payload: %w", err)
	}
	return spool.EachWire(func(raw []byte) error {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(raw))) //nolint:gosec // G115: bounded by store.MaxWireMessageSize (4 MiB)
		if _, err := w.Write(lenBuf[:]); err != nil {
			return fmt.Errorf("backup: compress payload: %w", err)
		}
		if _, err := w.Write(raw); err != nil {
			return fmt.Errorf("backup: compress payload: %w", err)
		}
		return nil
	})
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

// backupKeyDigest produces a compact pointer-free SHA-256 digest of a normalized store key
// so duplicate detection during streaming decode does not retain strings from discarded chunks.
func backupKeyDigest(k store.Key) [32]byte {
	h := sha256.New()
	var b [8]byte
	var nameBuf [256]byte
	writeBytes := func(p []byte) {
		binary.BigEndian.PutUint64(b[:], uint64(len(p)))
		_, _ = h.Write(b[:])
		_, _ = h.Write(p)
	}
	writeStr := func(s string) {
		binary.BigEndian.PutUint64(b[:], uint64(len(s)))
		_, _ = h.Write(b[:])
		_, _ = h.Write([]byte(s))
	}
	writeStr(string(k.Kind))
	writeBytes(k.Zone.Lower().AppendWire(nameBuf[:0]))
	writeStr(k.View)
	writeBytes(k.Name.Lower().AppendWire(nameBuf[:0]))
	binary.BigEndian.PutUint16(b[:2], uint16(k.Type))
	_, _ = h.Write(b[:2])
	writeStr(k.Account)
	writeStr(k.ID)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// readFrameInto reads exactly frameLen bytes from r into a reusable buffer without
// leaving unzeroed intermediate allocations on growth or allocating multi-MiB slices
// for truncated inputs.
func readFrameInto(buf *[]byte, r io.Reader, frameLen int) ([]byte, error) {
	if cap(*buf) >= frameLen || frameLen <= 64<<10 {
		if cap(*buf) < frameLen {
			clear((*buf)[:cap(*buf)])
			*buf = make([]byte, frameLen)
		} else {
			*buf = (*buf)[:frameLen]
		}
		if _, err := io.ReadFull(r, *buf); err != nil {
			clear(*buf)
			return nil, err
		}
		return *buf, nil
	}
	var probe [64 << 10]byte
	defer clear(probe[:])
	if _, err := io.ReadFull(r, probe[:]); err != nil {
		return nil, err
	}
	clear((*buf)[:cap(*buf)])
	*buf = make([]byte, frameLen)
	copy(*buf, probe[:])
	if _, err := io.ReadFull(r, (*buf)[len(probe):]); err != nil {
		clear(*buf)
		return nil, err
	}
	return *buf, nil
}

// walkRawFrames streams framed wire JSON chunks from r, calling onFrame for each chunk
// and immediately zeroing the reusable frame buffer after each call and on exit/panic.
func walkRawFrames(r io.Reader, knownLen int64, onFrame func(i, count int, raw []byte) error) (int, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		if errors.Is(err, ErrPayloadTooLarge) {
			return 0, err
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, fmt.Errorf("%w: truncated chunk count", ErrCorruptPayload)
		}
		return 0, fmt.Errorf("%w: decompress failed: %w", ErrCorruptPayload, err)
	}
	rawCount := binary.BigEndian.Uint32(lenBuf[:])
	if rawCount == 0 {
		return 0, fmt.Errorf("%w: snapshot contains zero chunks", ErrCorruptPayload)
	}
	if rawCount > maxChunkCount {
		return 0, fmt.Errorf("%w: chunk count %d exceeds limit", ErrPayloadTooLarge, rawCount)
	}
	count := int(rawCount)
	if knownLen >= 0 && int64(count) > (knownLen-4)/4 {
		return 0, fmt.Errorf("%w: chunk count %d exceeds remaining payload size", ErrCorruptPayload, count)
	}

	var frameBuf []byte
	defer func() {
		clear(frameBuf[:cap(frameBuf)])
	}()

	for i := range count {
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			if errors.Is(err, ErrPayloadTooLarge) {
				return 0, err
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, fmt.Errorf("%w: truncated length for chunk %d", ErrCorruptPayload, i)
			}
			return 0, fmt.Errorf("%w: decompress failed: %w", ErrCorruptPayload, err)
		}
		frameLen := int(binary.BigEndian.Uint32(lenBuf[:]))
		if frameLen <= 0 || frameLen > store.MaxWireMessageSize {
			return 0, fmt.Errorf("%w: invalid chunk %d length %d", ErrCorruptPayload, i, frameLen)
		}
		frame, err := readFrameInto(&frameBuf, r, frameLen)
		if err != nil {
			if errors.Is(err, ErrPayloadTooLarge) {
				return 0, err
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, fmt.Errorf("%w: truncated body for chunk %d", ErrCorruptPayload, i)
			}
			return 0, fmt.Errorf("%w: decompress failed: %w", ErrCorruptPayload, err)
		}

		ferr := onFrame(i, count, frame)
		clear(frame)
		if ferr != nil {
			return 0, ferr
		}
	}

	var trailing [1]byte
	n, err := io.ReadFull(r, trailing[:])
	if errors.Is(err, ErrPayloadTooLarge) {
		return 0, err
	}
	if n > 0 {
		return 0, fmt.Errorf("%w: unexpected trailing bytes", ErrCorruptPayload)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, fmt.Errorf("%w: decompress failed: %w", ErrCorruptPayload, err)
	}
	return count, nil
}

func validateAndDeliverChunk(
	i, count int,
	chunk *store.SnapshotChunk,
	summary *VerifyResult,
	seenItems, seenRRsets, seenGroupRRsets map[[32]byte]struct{},
	clearAfter bool,
	onChunk func(store.SnapshotChunk) error,
) error {
	keepSecrets := false
	defer func() {
		if clearAfter || !keepSecrets {
			store.ClearSnapshotChunk(chunk)
		}
	}()

	if chunk.Seq != i {
		return fmt.Errorf("%w: chunk %d has sequence %d", ErrCorruptPayload, i, chunk.Seq)
	}
	if chunk.Start != (i == 0) {
		return fmt.Errorf("%w: chunk %d has invalid start flag", ErrCorruptPayload, i)
	}
	if chunk.End != (i == count-1) {
		return fmt.Errorf("%w: chunk %d has invalid end flag", ErrCorruptPayload, i)
	}
	if i > 0 && (!chunk.Clock.IsZero() || len(chunk.Received) > 0) {
		return fmt.Errorf("%w: chunk %d unexpectedly carries header metadata", ErrCorruptPayload, i)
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
		d := backupKeyDigest(k)
		if _, dup := seenItems[d]; dup {
			return fmt.Errorf("%w: duplicate item %s", ErrCorruptPayload, k)
		}
		seenItems[d] = struct{}{}
		if !it.Value.IsZero() {
			switch it.Key.Kind {
			case store.KindZone:
				summary.Zones++
			case store.KindAccount:
				summary.Accounts++
			case store.KindRecordGroup:
				summary.RecordGroups++
			case store.KindTenant:
				summary.Tenants++
			case store.KindGenerateRule:
				summary.GenerateRules++
			case store.KindManagedKey:
				summary.ManagedKeys++
			case store.KindZoneCertificate:
				summary.ZoneCertificates++
			case store.KindZoneCertAccount:
				summary.ZoneCertAccounts++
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
		d := backupKeyDigest(k)
		if _, dup := seenRRsets[d]; dup {
			return fmt.Errorf("%w: duplicate rrset %s", ErrCorruptPayload, k)
		}
		seenRRsets[d] = struct{}{}
		if !rr.Value.IsZero() {
			summary.RRsets++
		}
	}
	for _, gr := range chunk.GroupRRsets {
		k := store.Key{
			Kind: gr.Key.Kind,
			ID:   gr.Key.ID,
			Name: gr.Key.Name.Lower(),
			Type: gr.Key.Type,
		}
		d := backupKeyDigest(k)
		if _, dup := seenGroupRRsets[d]; dup {
			return fmt.Errorf("%w: duplicate group rrset %s", ErrCorruptPayload, k)
		}
		seenGroupRRsets[d] = struct{}{}
		if !gr.Value.IsZero() {
			summary.GroupRRsets++
		}
	}
	summary.Batches += len(chunk.Batches)
	if onChunk != nil {
		if err := onChunk(*chunk); err != nil {
			return err
		}
	}
	keepSecrets = true
	return nil
}

// decodeChunksStream streams framed wire snapshot chunks from r, validating structural
// integrity one chunk at a time without retaining all chunks in memory. Each chunk is
// delivered to onChunk (when non-nil) and its decrypted secrets are immediately zeroed
// after onChunk returns, including on error or panic (D-0064).
func decodeChunksStream(r io.Reader, knownLen int64, onChunk func(store.SnapshotChunk) error) (VerifyResult, error) {
	return decodeChunksStreamInternal(r, knownLen, true, onChunk)
}

func decodeChunksStreamInternal(r io.Reader, knownLen int64, clearAfter bool, onChunk func(store.SnapshotChunk) error) (VerifyResult, error) {
	var summary VerifyResult
	seenItems := make(map[[32]byte]struct{})
	seenRRsets := make(map[[32]byte]struct{})
	seenGroupRRsets := make(map[[32]byte]struct{})

	count, err := walkRawFrames(r, knownLen, func(i, total int, frame []byte) error {
		chunk, uerr := store.UnmarshalWireSnapshot(frame)
		clear(frame)
		if uerr != nil {
			return fmt.Errorf("%w: chunk %d: %w", ErrCorruptPayload, i, uerr)
		}
		return validateAndDeliverChunk(i, total, &chunk, &summary, seenItems, seenRRsets, seenGroupRRsets, clearAfter, onChunk)
	})
	if err != nil {
		return VerifyResult{}, err
	}
	summary.ChunkCount = count
	return summary, nil
}

// decodeChunks parses framed wire snapshot chunks from a byte slice.
func decodeChunks(payload []byte) ([]store.SnapshotChunk, VerifyResult, error) {
	return decodeChunksFrom(bytes.NewReader(payload), int64(len(payload)))
}

// decodeChunksFrom streams framed wire snapshot chunks from r and collects all chunks
// after validating structural integrity. On error, all partially decoded chunks have
// their secret buffers zeroed before returning (D-0064).
func decodeChunksFrom(r io.Reader, knownLen int64) ([]store.SnapshotChunk, VerifyResult, error) {
	var chunks []store.SnapshotChunk
	ok := false
	defer func() {
		if !ok {
			ClearDecodedBackup(&DecodedBackup{Chunks: chunks})
		}
	}()
	summary, err := decodeChunksStreamInternal(r, knownLen, false, func(c store.SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	})
	if err != nil {
		return nil, VerifyResult{}, err
	}
	ok = true
	return chunks, summary, nil
}

func currentSchemaVersion() uint32 {
	v := store.SchemaVersion()
	if v <= 0 || v > math.MaxUint32 {
		return 0
	}
	return uint32(v)
}

// CreateBytes exports a consistent snapshot from st via an ephemeral encrypted staging
// spool, compresses it with gzip, and encrypts it with AES-256-GCM using key and the
// fixed header as AAD. Export aborts immediately with ErrPayloadTooLarge if the
// decompressed stream exceeds maxBackupDecompressedSize.
func CreateBytes(ctx context.Context, st *store.Store, serverName string, key []byte, now time.Time) ([]byte, Header, error) {
	if st == nil {
		return nil, Header{}, errors.New("backup: store is nil")
	}
	if err := validateKey(key); err != nil {
		return nil, Header{}, err
	}
	schemaVer := currentSchemaVersion()
	if schemaVer == 0 {
		return nil, Header{}, fmt.Errorf("%w: invalid store schema version %d", ErrInvalidFormat, store.SchemaVersion())
	}
	if maxBackupDecompressedSize < 4 {
		return nil, Header{}, fmt.Errorf("%w: decompressed backup exceeds %d bytes", ErrPayloadTooLarge, maxBackupDecompressedSize)
	}

	spool, err := st.NewSnapshotSpool()
	if err != nil {
		return nil, Header{}, fmt.Errorf("backup: create spool: %w", err)
	}
	defer func() { _ = spool.Close() }()

	plainBytes := int64(4) // leading uint32 chunk count
	if err := st.ExportSnapshot(ctx, func(c store.SnapshotChunk) error {
		defer store.ClearSnapshotChunk(&c)
		if createBytesOnChunk != nil {
			createBytesOnChunk(c.Seq)
		}
		raw, merr := store.MarshalWireSnapshot(c)
		if merr != nil {
			return merr
		}
		defer clear(raw)
		if spool.Count() >= maxChunkCount {
			return fmt.Errorf("%w: too many snapshot chunks", ErrPayloadTooLarge)
		}
		plainBytes += 4 + int64(len(raw))
		if plainBytes > maxBackupDecompressedSize {
			return fmt.Errorf("%w: decompressed backup exceeds %d bytes", ErrPayloadTooLarge, maxBackupDecompressedSize)
		}
		return spool.WriteWire(raw)
	}); err != nil {
		if errors.Is(err, ErrPayloadTooLarge) {
			return nil, Header{}, err
		}
		return nil, Header{}, fmt.Errorf("backup: export snapshot: %w", err)
	}
	return sealBackupSpool(spool, FormatVersion, schemaVer, serverName, key, now)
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
	return sealBackupStream(
		func(w io.Writer) error { return encodeChunksTo(w, chunks) },
		nil,
		formatVer, schemaVer, serverName, key, now,
	)
}

// sealBackupSpool compresses staged wire chunks from spool, closes the spool immediately
// after compression completes, and encrypts the gzip stream in-place with AES-256-GCM.
func sealBackupSpool(spool *store.SnapshotSpool, formatVer uint16, schemaVer uint32, serverName string, key []byte, now time.Time) ([]byte, Header, error) {
	return sealBackupStream(
		func(w io.Writer) error { return encodeSpoolTo(w, spool) },
		func() { _ = spool.Close() },
		formatVer, schemaVer, serverName, key, now,
	)
}

func sealBackupStream(writePlain func(w io.Writer) error, onAfterCompress func(), formatVer uint16, schemaVer uint32, serverName string, key []byte, now time.Time) ([]byte, Header, error) {
	if err := validateKey(key); err != nil {
		return nil, Header{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	serverName = truncateUTF8(serverName, maxServerNameLen)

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

	maxFile := maxBackupFileSize
	if maxFile < int64(len(aad))+int64(gcm.Overhead()) {
		return nil, Header{}, fmt.Errorf("%w: sealed backup exceeds %d bytes", ErrPayloadTooLarge, maxFile)
	}

	gzBuf := cappedBuffer{
		maxLen: maxFile - int64(gcm.Overhead()),
		maxCap: maxFile,
		limit:  maxFile,
	}
	sealed := false
	defer func() {
		if !sealed {
			gzBuf.clear()
		}
	}()

	if _, err := gzBuf.Write(aad); err != nil {
		return nil, Header{}, err
	}

	gz := gzip.NewWriter(&gzBuf)
	gz.ModTime = now.Truncate(time.Second)
	lw := &limitedCountWriter{w: gz, limit: maxBackupDecompressedSize}
	if err := writePlain(lw); err != nil {
		_ = gz.Close()
		return nil, Header{}, err
	}
	if err := gz.Close(); err != nil {
		if errors.Is(err, ErrPayloadTooLarge) {
			return nil, Header{}, err
		}
		return nil, Header{}, fmt.Errorf("backup: finish gzip stream: %w", err)
	}
	if onAfterCompress != nil {
		onAfterCompress()
	}

	if err := gzBuf.growTail(gcm.Overhead()); err != nil {
		return nil, Header{}, err
	}
	aadLen := len(aad)
	aadPart := gzBuf.buf[:aadLen]
	plainPart := gzBuf.buf[aadLen:]
	ct := gcm.Seal(plainPart[:0], nonce[:], plainPart, aadPart)
	out := gzBuf.buf[:aadLen+len(ct)]
	sealed = true
	return out, hdr, nil
}

// ClearDecodedBackup zeroes all decrypted secret byte slices (DNSSEC private keys and TSIG
// secrets) held inside decoded snapshot chunks (F17, specs/003, specs/006, specs/007, D-0064).
func ClearDecodedBackup(d *DecodedBackup) {
	if d == nil {
		return
	}
	for i := range d.Chunks {
		store.ClearSnapshotChunk(&d.Chunks[i])
	}
}

// decryptBackupBytes authenticates and decrypts data into compressed gzip bytes.
// When inPlace is true, decryption reuses data's ciphertext backing storage to avoid a
// second multi-MiB allocation; callers passing inPlace=true must own data exclusively
// and wipe it via clear(data) on exit.
func decryptBackupBytes(data, key []byte, maxSchemaVersion uint32, inPlace bool) (Header, []byte, error) {
	if err := validateKey(key); err != nil {
		return Header{}, nil, err
	}
	if int64(len(data)) > maxBackupFileSize {
		return Header{}, nil, fmt.Errorf("%w: backup exceeds %d bytes", ErrPayloadTooLarge, maxBackupFileSize)
	}
	hdr, aad, err := parseHeader(data, maxSchemaVersion)
	if err != nil {
		return Header{}, nil, err
	}
	ciphertext := data[len(aad):]

	block, err := aes.NewCipher(key)
	if err != nil {
		return Header{}, nil, fmt.Errorf("backup: init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Header{}, nil, fmt.Errorf("backup: init GCM: %w", err)
	}
	if len(ciphertext) < gcm.Overhead() {
		return Header{}, nil, fmt.Errorf("%w: truncated ciphertext", ErrAuthFailed)
	}

	var dst []byte
	if inPlace {
		dst = ciphertext[:0]
	}
	compressed, err := gcm.Open(dst, hdr.Nonce[:], ciphertext, aad)
	if err != nil {
		return Header{}, nil, ErrAuthFailed
	}
	return hdr, compressed, nil
}

func streamGzipPayload(compressed []byte, fn func(r io.Reader) error) error {
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return fmt.Errorf("%w: invalid gzip header: %w", ErrCorruptPayload, err)
	}
	defer func() { _ = gz.Close() }()

	// Guard against zip bombs with a strict streaming decompression limit.
	lr := newLimitedPayloadReader(gz, maxBackupDecompressedSize)
	if err := fn(lr); err != nil {
		if errors.Is(err, ErrCorruptPayload) && !lr.exceeded {
			if _, drainErr := io.Copy(io.Discard, lr); errors.Is(drainErr, ErrPayloadTooLarge) {
				return drainErr
			}
		}
		return err
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("%w: gzip checksum verification failed: %w", ErrCorruptPayload, err)
	}
	return nil
}

func decodeCompressedStream(compressed []byte, hdr Header, sizeBytes int64, clearAfter bool, onChunk func(store.SnapshotChunk) error) (VerifyResult, error) {
	var summary VerifyResult
	if err := streamGzipPayload(compressed, func(r io.Reader) error {
		var err error
		summary, err = decodeChunksStreamInternal(r, -1, clearAfter, onChunk)
		return err
	}); err != nil {
		return VerifyResult{}, err
	}
	summary.FormatVersion = hdr.FormatVersion
	summary.SchemaVersion = hdr.SchemaVersion
	summary.CreatedAt = hdr.CreatedAt
	summary.ServerName = hdr.ServerName
	summary.SizeBytes = sizeBytes
	return summary, nil
}

// streamCompressedFramesToSpool decompresses a validated gzip backup stream and stages
// each raw wire JSON frame directly into spool without unmarshaling or retaining chunks.
func streamCompressedFramesToSpool(compressed []byte, spool *store.SnapshotSpool) error {
	return streamGzipPayload(compressed, func(r io.Reader) error {
		_, err := walkRawFrames(r, -1, func(i, _ int, raw []byte) error {
			if err := spool.WriteWire(raw); err != nil {
				return fmt.Errorf("backup: stage chunk %d: %w", i, err)
			}
			return nil
		})
		return err
	})
}

// streamBackupFile reads path, decrypts it in-place, and streams every validated chunk to
// onChunk while zeroing per-chunk secrets and decrypted buffers immediately (D-0064).
func streamBackupFile(path string, key []byte, maxSchemaVersion uint32, onChunk func(store.SnapshotChunk) error) (Header, VerifyResult, error) {
	if err := validateKey(key); err != nil {
		return Header{}, VerifyResult{}, err
	}
	data, err := readBackupFile(path)
	if err != nil {
		return Header{}, VerifyResult{}, err
	}
	defer clear(data)

	hdr, compressed, err := decryptBackupBytes(data, key, maxSchemaVersion, true)
	if err != nil {
		return Header{}, VerifyResult{}, err
	}
	summary, err := decodeCompressedStream(compressed, hdr, int64(len(data)), true, onChunk)
	if err != nil {
		return Header{}, VerifyResult{}, err
	}
	return hdr, summary, nil
}

// VerifyBytes validates an in-memory backup blob in streaming mode without mutating data
// or writing anything to disk.
func VerifyBytes(data, key []byte) (*VerifyResult, error) {
	hdr, compressed, err := decryptBackupBytes(data, key, currentSchemaVersion(), false)
	if err != nil {
		return nil, err
	}
	defer clear(compressed)

	summary, err := decodeCompressedStream(compressed, hdr, int64(len(data)), true, nil)
	if err != nil {
		return nil, err
	}
	return &summary, nil
}

// ReadBackupBytes verifies, decrypts, decompresses, and decodes an in-memory backup blob
// without mutating data.
func ReadBackupBytes(data, key []byte) (*DecodedBackup, error) {
	return decodeBackupBytes(data, key, currentSchemaVersion(), false)
}

func decodeBackupBytes(data, key []byte, maxSchemaVersion uint32, inPlace bool) (*DecodedBackup, error) {
	hdr, compressed, err := decryptBackupBytes(data, key, maxSchemaVersion, inPlace)
	if err != nil {
		return nil, err
	}
	defer func() {
		clear(compressed)
		compressed = nil
	}()

	var chunks []store.SnapshotChunk
	ok := false
	defer func() {
		if !ok {
			ClearDecodedBackup(&DecodedBackup{Chunks: chunks})
		}
	}()

	summary, err := decodeCompressedStream(compressed, hdr, int64(len(data)), false, func(c store.SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	})
	if err != nil {
		return nil, err
	}
	clear(compressed)
	compressed = nil
	ok = true

	return &DecodedBackup{
		Header: hdr,
		Info:   summary,
		Chunks: chunks,
	}, nil
}

// Verify reads and fully validates the backup file at path using key in streaming mode
// without writing anything to disk or retaining chunks in memory (specs/015:60).
// Any 1-bit modification or wrong key fails immediately.
func Verify(path string, key []byte) (*VerifyResult, error) {
	_, summary, err := streamBackupFile(path, key, currentSchemaVersion(), nil)
	if err != nil {
		return nil, err
	}
	return &summary, nil
}

// ReadBackup reads, verifies, decrypts in-place, and decodes the backup file at path.
func ReadBackup(path string, key []byte) (*DecodedBackup, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	data, err := readBackupFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return decodeBackupBytes(data, key, currentSchemaVersion(), true)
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

// readBackupFile reads a regular non-symlink backup file bounded by maxBackupFileSize,
// pre-allocating info.Size()+1 so files between 64 MiB and 128 MiB do not double-allocate.
func readBackupFile(path string) ([]byte, error) {
	f, info, err := openRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	size := info.Size()
	if size < 0 {
		return nil, fmt.Errorf("%w: invalid file size %d", ErrInvalidFormat, size)
	}
	if size > maxBackupFileSize {
		return nil, fmt.Errorf("%w: file size %d exceeds %d bytes", ErrPayloadTooLarge, size, maxBackupFileSize)
	}
	capHint := min(size+1, maxBackupFileSize+1)
	buf := make([]byte, capHint)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("backup: read %s: %w", path, err)
	}
	data := buf[:n]
	if err == nil {
		// File grew past info.Size() while reading; drain any remaining bytes up to maxBackupFileSize+1.
		remLimit := (maxBackupFileSize + 1) - int64(n)
		if remLimit <= 0 {
			return nil, fmt.Errorf("%w: file exceeds %d bytes", ErrPayloadTooLarge, maxBackupFileSize)
		}
		tail, rerr := io.ReadAll(io.LimitReader(f, remLimit))
		if rerr != nil {
			return nil, fmt.Errorf("backup: read %s: %w", path, rerr)
		}
		data = append(data, tail...)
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
