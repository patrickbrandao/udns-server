// Package geoip implements a pure-Go, zero-dependency MaxMind DB (MMDB v2)
// reader and live-reloading file watcher for country-level IP lookups
// (specs/017, D-0024, D-0044).
package geoip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
)

const (
	// MaxFileSize limits the maximum size of an MMDB file accepted by Open and Parse (128 MiB).
	MaxFileSize = 128 << 20

	// maxMetadataSearch is the maximum number of trailing bytes scanned for the
	// MMDB metadata marker, as defined by the MaxMind DB v2 specification.
	maxMetadataSearch = 128 * 1024

	// dataSeparatorSize is the fixed 16-byte zero separator between the search
	// tree and the data section in MMDB v2 files.
	dataSeparatorSize = 16

	// maxDecodeDepth bounds nested structures and pointer indirections to
	// prevent stack overflow or pointer cycles in malformed files.
	maxDecodeDepth = 16

	// maxDecodeSteps bounds total decoding steps per lookup or metadata parse
	// to defeat exponential DAG bombs in untrusted MMDB data sections.
	maxDecodeSteps = 4096
)

// Sentinel errors returned by Open and Parse.
var (
	ErrInvalidFormat      = errors.New("invalid MMDB file format")
	ErrFileTooLarge       = errors.New("MMDB file exceeds maximum allowed size")
	ErrUnsupportedVersion = errors.New("unsupported MMDB binary format version")
	ErrCorrupt            = errors.New("corrupt MMDB database")
)

var metadataMarker = []byte("\xab\xcd\xefMaxMind.com")

// isoCodes pre-allocates every 2-letter uppercase ASCII country code ("AA".."ZZ")
// so Country lookups return a string with zero heap allocations and without
// retaining references to the backing MMDB byte slice.
var isoCodes [26][26]string

func init() {
	var buf [2]byte
	for i := range 26 {
		buf[0] = byte('A' + i)
		for j := range 26 {
			buf[1] = byte('A' + j)
			isoCodes[i][j] = string(buf[:])
		}
	}
}

// MMDB data type numbers (MaxMind DB v2 specification).
const (
	typeExtended  = 0
	typePointer   = 1
	typeString    = 2
	typeDouble    = 3
	typeBytes     = 4
	typeUint16    = 5
	typeUint32    = 6
	typeMap       = 7
	typeInt32     = 8
	typeUint64    = 9
	typeUint128   = 10
	typeArray     = 11
	typeContainer = 12
	typeEndMarker = 13
	typeBoolean   = 14
	typeFloat     = 15
)

// Metadata holds parsed fields from the MMDB v2 metadata section.
type Metadata struct {
	MajorVersion uint16
	MinorVersion uint16
	NodeCount    uint32
	RecordSize   uint16
	IPVersion    uint16
	DatabaseType string
	BuildEpoch   uint64
}

// DB is an immutable, concurrency-safe MaxMind DB v2 reader.
// Lookups via Country are lock-free and allocate zero bytes on the heap.
type DB struct {
	meta        Metadata
	tree        []byte
	dataSection []byte
	nodeBytes   uint64
	ipv4Start   uint32
}

// Open reads and validates a MaxMind DB v2 file from disk.
// Symlinks are followed so operators can atomically swap database files.
func Open(path string) (*DB, error) {
	preInfo, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !preInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file", ErrInvalidFormat)
	}

	f, err := os.Open(path) //nolint:gosec // G304: path is chosen by operator configuration
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(preInfo, info) {
		return nil, fmt.Errorf("%w: not a regular file", ErrInvalidFormat)
	}
	if info.Size() > MaxFileSize {
		return nil, fmt.Errorf("%w: %d bytes (limit %d)", ErrFileTooLarge, info.Size(), MaxFileSize)
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxFileSize {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrFileTooLarge, MaxFileSize)
	}
	return parseBytes(raw)
}

// Parse validates and constructs a DB from raw MMDB v2 bytes.
// The input slice is copied so subsequent caller mutations cannot affect DB.
func Parse(data []byte) (*DB, error) {
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("%w: %d bytes (limit %d)", ErrFileTooLarge, len(data), MaxFileSize)
	}
	return parseBytes(bytes.Clone(data))
}

func parseBytes(data []byte) (*DB, error) {
	if len(data) < len(metadataMarker) {
		return nil, fmt.Errorf("%w: file too short", ErrInvalidFormat)
	}

	searchStart := 0
	if len(data) > maxMetadataSearch {
		searchStart = len(data) - maxMetadataSearch
	}
	relIdx := bytes.LastIndex(data[searchStart:], metadataMarker)
	if relIdx < 0 {
		return nil, fmt.Errorf("%w: metadata marker not found", ErrInvalidFormat)
	}
	markerPos := searchStart + relIdx
	metaBytes := data[markerPos+len(metadataMarker):]

	meta, err := decodeMetadata(metaBytes)
	if err != nil {
		return nil, err
	}
	if meta.MajorVersion != 2 {
		return nil, fmt.Errorf("%w: major version %d", ErrUnsupportedVersion, meta.MajorVersion)
	}
	switch meta.RecordSize {
	case 24, 28, 32:
	default:
		return nil, fmt.Errorf("%w: unsupported record_size %d", ErrInvalidFormat, meta.RecordSize)
	}
	if meta.IPVersion != 4 && meta.IPVersion != 6 {
		return nil, fmt.Errorf("%w: unsupported ip_version %d", ErrInvalidFormat, meta.IPVersion)
	}
	if meta.NodeCount == 0 {
		return nil, fmt.Errorf("%w: node_count must be positive", ErrCorrupt)
	}

	nodeBytes := uint64(meta.RecordSize) * 2 / 8
	treeSize := uint64(meta.NodeCount) * nodeBytes
	dataStart := treeSize + dataSeparatorSize
	markerU := uint64(markerPos) //nolint:gosec // G115: markerPos >= 0 (index into data)
	if treeSize > markerU || dataStart > markerU {
		return nil, fmt.Errorf("%w: search tree extends past metadata marker", ErrCorrupt)
	}
	// Verify the 16-byte zero data section separator.
	for _, b := range data[treeSize:dataStart] {
		if b != 0 {
			return nil, fmt.Errorf("%w: invalid data section separator", ErrCorrupt)
		}
	}

	db := &DB{
		meta:        meta,
		tree:        data[:treeSize],
		dataSection: data[dataStart:markerPos],
		nodeBytes:   nodeBytes,
	}

	if meta.IPVersion == 6 {
		// Pre-compute the IPv4 subtree root at ::/96 (96 zero bits from node 0).
		node := uint32(0)
		for range 96 {
			if node >= meta.NodeCount {
				break
			}
			node = db.readNode(node, 0)
		}
		db.ipv4Start = node
	}

	return db, nil
}

// Metadata returns a copy of the database metadata.
func (db *DB) Metadata() Metadata {
	if db == nil {
		return Metadata{}
	}
	return db.meta
}

// Country looks up the ISO 3166-1 alpha-2 uppercase country code for ip.
// It checks country.iso_code first and falls back to registered_country.iso_code.
// Country is lock-free, nil-safe, and performs zero heap allocations.
func (db *DB) Country(ip netip.Addr) (string, bool) {
	code, _, ok := db.CountryPrefix(ip)
	return code, ok
}

// CountryPrefix looks up the ISO 3166-1 alpha-2 uppercase country code for ip together
// with the MMDB network prefix length (in bits: 0..32 for IPv4, 0..128 for IPv6) of the
// matched tree node, used for RFC 7871 ECS SCOPE PREFIX-LENGTH calculation (specs/017, D-0060).
// CountryPrefix is lock-free, nil-safe, and performs zero heap allocations.
func (db *DB) CountryPrefix(ip netip.Addr) (string, int, bool) {
	if db == nil || !ip.IsValid() {
		return "", 0, false
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}

	var node uint32
	var depth int
	if ip.Is4() {
		a4 := ip.As4()
		if db.meta.IPVersion == 6 {
			node = db.ipv4Start
		}
		if node < db.meta.NodeCount {
			node, depth = db.walkBits(node, a4[:])
		}
	} else {
		if db.meta.IPVersion == 4 {
			return "", 0, false
		}
		a6 := ip.As16()
		node, depth = db.walkBits(0, a6[:])
	}

	if node <= db.meta.NodeCount {
		return "", depth, false
	}
	diff := node - db.meta.NodeCount
	if diff < dataSeparatorSize {
		return "", depth, false
	}
	offset := diff - dataSeparatorSize
	if uint64(offset) >= uint64(len(db.dataSection)) {
		return "", depth, false
	}
	code, ok := extractCountryCode(db.dataSection, offset)
	return code, depth, ok
}

func (db *DB) walkBits(node uint32, addr []byte) (uint32, int) {
	nodeCount := db.meta.NodeCount
	depth := 0
	for _, b := range addr {
		for shift := 7; shift >= 0; shift-- {
			bit := (b >> uint(shift)) & 1
			node = db.readNode(node, bit)
			depth++
			if node >= nodeCount {
				return node, depth
			}
		}
	}
	return node, depth
}

func (db *DB) readNode(node uint32, bit byte) uint32 {
	base := uint64(node) * db.nodeBytes
	switch db.meta.RecordSize {
	case 24:
		off := base + uint64(bit)*3
		b := db.tree[off : off+3]
		return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
	case 28:
		b := db.tree[base : base+7]
		if bit == 0 {
			return (uint32(b[3])&0xF0)<<20 | uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		}
		return (uint32(b[3])&0x0F)<<24 | uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6])
	default: // 32
		off := base + uint64(bit)*4
		return binary.BigEndian.Uint32(db.tree[off : off+4])
	}
}

// dataDecoder walks an MMDB data section (or metadata section) with strict
// bounds, depth, and step-budget enforcement.
type dataDecoder struct {
	buf   []byte
	steps int
}

func (d *dataDecoder) step() bool {
	d.steps++
	return d.steps <= maxDecodeSteps
}

// readHeader reads a control byte and decodes its type number and size (or
// pointer target offset when typ == typePointer).
func (d *dataDecoder) readHeader(offset uint32) (typ byte, size uint32, next uint32, ok bool) {
	if !d.step() || uint64(offset) >= uint64(len(d.buf)) {
		return 0, 0, 0, false
	}
	ctrl := d.buf[offset]
	offset++

	typ = ctrl >> 5
	if typ == typePointer {
		ptrSize := (ctrl >> 3) & 0x03
		val := uint32(ctrl & 0x07)
		need := uint32(ptrSize) + 1
		if uint64(offset)+uint64(need) > uint64(len(d.buf)) {
			return 0, 0, 0, false
		}
		var target uint32
		switch ptrSize {
		case 0:
			target = (val << 8) | uint32(d.buf[offset])
		case 1:
			target = ((val << 16) | (uint32(d.buf[offset]) << 8) | uint32(d.buf[offset+1])) + 2048
		case 2:
			target = ((val << 24) | (uint32(d.buf[offset]) << 16) | (uint32(d.buf[offset+1]) << 8) | uint32(d.buf[offset+2])) + 526336
		case 3:
			target = binary.BigEndian.Uint32(d.buf[offset : offset+4])
		}
		return typePointer, target, offset + need, true
	}

	if typ == typeExtended {
		if uint64(offset) >= uint64(len(d.buf)) {
			return 0, 0, 0, false
		}
		ext := d.buf[offset]
		offset++
		if ext > typeFloat-7 {
			return 0, 0, 0, false
		}
		typ = ext + 7
	}

	sizeField := ctrl & 0x1F
	switch {
	case sizeField < 29:
		size = uint32(sizeField)
	case sizeField == 29:
		if uint64(offset) >= uint64(len(d.buf)) {
			return 0, 0, 0, false
		}
		size = 29 + uint32(d.buf[offset])
		offset++
	case sizeField == 30:
		if uint64(offset)+2 > uint64(len(d.buf)) {
			return 0, 0, 0, false
		}
		size = 285 + (uint32(d.buf[offset])<<8 | uint32(d.buf[offset+1]))
		offset += 2
	case sizeField == 31:
		if uint64(offset)+3 > uint64(len(d.buf)) {
			return 0, 0, 0, false
		}
		size = 65821 + (uint32(d.buf[offset])<<16 | uint32(d.buf[offset+1])<<8 | uint32(d.buf[offset+2]))
		offset += 3
	}
	return typ, size, offset, true
}

// resolve follows up to maxDecodeDepth pointer indirections and returns the
// resolved type, size, payload offset, and the offset immediately following the
// original item in the caller's stream.
func (d *dataDecoder) resolve(offset uint32, depth int) (typ byte, size uint32, body uint32, after uint32, ok bool) {
	typ, size, next, ok := d.readHeader(offset)
	if !ok {
		return 0, 0, 0, 0, false
	}
	if typ != typePointer {
		return typ, size, next, 0, true
	}
	// Pointer: the caller continues at next, while the value itself lives at size.
	after = next
	target := size
	for dDepth := depth + 1; dDepth <= maxDecodeDepth; dDepth++ {
		t2, s2, n2, ok2 := d.readHeader(target)
		if !ok2 {
			return 0, 0, 0, 0, false
		}
		if t2 != typePointer {
			return t2, s2, n2, after, true
		}
		target = s2
	}
	return 0, 0, 0, 0, false
}

// skipValue advances past one complete MMDB value at offset.
func (d *dataDecoder) skipValue(offset uint32, depth int) (uint32, bool) {
	if depth > maxDecodeDepth {
		return 0, false
	}
	typ, size, next, ok := d.readHeader(offset)
	if !ok {
		return 0, false
	}
	switch typ {
	case typePointer, typeBoolean, typeEndMarker:
		// Pointer only occupies its pointer encoding in the stream;
		// boolean and end_marker have zero payload bytes.
		return next, true
	case typeString, typeDouble, typeBytes, typeUint16, typeUint32, typeInt32, typeUint64, typeUint128, typeFloat:
		end := uint64(next) + uint64(size)
		if end > uint64(len(d.buf)) {
			return 0, false
		}
		return uint32(end), true //nolint:gosec // G115: bounded by len(d.buf) <= MaxFileSize
	case typeMap:
		cur := next
		for range size {
			if !d.step() {
				return 0, false
			}
			var ok bool
			if cur, ok = d.skipValue(cur, depth+1); !ok {
				return 0, false
			}
			if cur, ok = d.skipValue(cur, depth+1); !ok {
				return 0, false
			}
		}
		return cur, true
	case typeArray:
		cur := next
		for range size {
			if !d.step() {
				return 0, false
			}
			var ok bool
			if cur, ok = d.skipValue(cur, depth+1); !ok {
				return 0, false
			}
		}
		return cur, true
	default:
		return 0, false
	}
}

// readString reads a UTF-8 string (following pointers) and returns its raw
// byte slice inside d.buf along with the stream offset after the string item.
func (d *dataDecoder) readString(offset uint32, depth int) ([]byte, uint32, bool) {
	typ, size, body, after, ok := d.resolve(offset, depth)
	if !ok || typ != typeString {
		return nil, 0, false
	}
	end := uint64(body) + uint64(size)
	if end > uint64(len(d.buf)) {
		return nil, 0, false
	}
	next := uint32(end) //nolint:gosec // G115: bounded by len(d.buf) <= MaxFileSize
	if after != 0 {
		next = after
	}
	return d.buf[body:end], next, true
}

// readUint64 reads an unsigned integer (uint16, uint32, or uint64) following pointers.
func (d *dataDecoder) readUint64(offset uint32, depth int) (uint64, uint32, bool) {
	typ, size, body, after, ok := d.resolve(offset, depth)
	if !ok {
		return 0, 0, false
	}
	var maxBytes uint32
	switch typ {
	case typeUint16:
		maxBytes = 2
	case typeUint32:
		maxBytes = 4
	case typeUint64:
		maxBytes = 8
	default:
		return 0, 0, false
	}
	if size > maxBytes || uint64(body)+uint64(size) > uint64(len(d.buf)) {
		return 0, 0, false
	}
	var v uint64
	for i := range size {
		v = (v << 8) | uint64(d.buf[body+i])
	}
	next := body + size
	if after != 0 {
		next = after
	}
	return v, next, true
}

func decodeMetadata(buf []byte) (Metadata, error) {
	d := dataDecoder{buf: buf}
	typ, count, cur, _, ok := d.resolve(0, 0)
	if !ok || typ != typeMap {
		return Metadata{}, fmt.Errorf("%w: metadata is not a map", ErrInvalidFormat)
	}

	var meta Metadata
	var hasMajor, hasNodeCount, hasRecordSize, hasIPVersion bool
	for range count {
		key, valOff, ok := d.readString(cur, 1)
		if !ok {
			return Metadata{}, fmt.Errorf("%w: invalid metadata key", ErrCorrupt)
		}
		switch {
		case bytesEqualString(key, "binary_format_major_version"):
			v, next, ok := d.readUint64(valOff, 1)
			if !ok || v > 0xFFFF {
				return Metadata{}, fmt.Errorf("%w: invalid binary_format_major_version", ErrCorrupt)
			}
			meta.MajorVersion, hasMajor, cur = uint16(v), true, next
		case bytesEqualString(key, "binary_format_minor_version"):
			v, next, ok := d.readUint64(valOff, 1)
			if !ok || v > 0xFFFF {
				return Metadata{}, fmt.Errorf("%w: invalid binary_format_minor_version", ErrCorrupt)
			}
			meta.MinorVersion, cur = uint16(v), next
		case bytesEqualString(key, "node_count"):
			v, next, ok := d.readUint64(valOff, 1)
			if !ok || v > 0xFFFFFFFF {
				return Metadata{}, fmt.Errorf("%w: invalid node_count", ErrCorrupt)
			}
			meta.NodeCount, hasNodeCount, cur = uint32(v), true, next
		case bytesEqualString(key, "record_size"):
			v, next, ok := d.readUint64(valOff, 1)
			if !ok || v > 0xFFFF {
				return Metadata{}, fmt.Errorf("%w: invalid record_size", ErrCorrupt)
			}
			meta.RecordSize, hasRecordSize, cur = uint16(v), true, next
		case bytesEqualString(key, "ip_version"):
			v, next, ok := d.readUint64(valOff, 1)
			if !ok || v > 0xFFFF {
				return Metadata{}, fmt.Errorf("%w: invalid ip_version", ErrCorrupt)
			}
			meta.IPVersion, hasIPVersion, cur = uint16(v), true, next
		case bytesEqualString(key, "database_type"):
			b, next, ok := d.readString(valOff, 1)
			if !ok {
				return Metadata{}, fmt.Errorf("%w: invalid database_type", ErrCorrupt)
			}
			meta.DatabaseType, cur = string(b), next
		case bytesEqualString(key, "build_epoch"):
			v, next, ok := d.readUint64(valOff, 1)
			if !ok {
				return Metadata{}, fmt.Errorf("%w: invalid build_epoch", ErrCorrupt)
			}
			meta.BuildEpoch, cur = v, next
		default:
			next, ok := d.skipValue(valOff, 1)
			if !ok {
				return Metadata{}, fmt.Errorf("%w: malformed metadata value", ErrCorrupt)
			}
			cur = next
		}
	}
	if !hasMajor || !hasNodeCount || !hasRecordSize || !hasIPVersion {
		return Metadata{}, fmt.Errorf("%w: missing required metadata fields", ErrInvalidFormat)
	}
	return meta, nil
}

// extractCountryCode reads country.iso_code (falling back to
// registered_country.iso_code) from the top-level MMDB record map at offset.
func extractCountryCode(dataSection []byte, offset uint32) (string, bool) {
	d := dataDecoder{buf: dataSection}
	typ, count, cur, _, ok := d.resolve(offset, 0)
	if !ok || typ != typeMap {
		return "", false
	}

	var fallback string
	for range count {
		key, valOff, ok := d.readString(cur, 1)
		if !ok {
			return fallback, fallback != ""
		}
		switch {
		case bytesEqualString(key, "country"):
			code, next, ok := d.readSubMapISOCode(valOff, 1)
			if !ok {
				return fallback, fallback != ""
			}
			if code != "" {
				return code, true
			}
			cur = next
		case bytesEqualString(key, "registered_country"):
			code, next, ok := d.readSubMapISOCode(valOff, 1)
			if !ok {
				return fallback, fallback != ""
			}
			if fallback == "" && code != "" {
				fallback = code
			}
			cur = next
		default:
			next, ok := d.skipValue(valOff, 1)
			if !ok {
				return fallback, fallback != ""
			}
			cur = next
		}
	}
	return fallback, fallback != ""
}

// readSubMapISOCode reads an inner map (country or registered_country),
// extracting its iso_code field if present, and returns the stream offset
// immediately after the sub-map value.
func (d *dataDecoder) readSubMapISOCode(offset uint32, depth int) (code string, next uint32, ok bool) {
	if depth > maxDecodeDepth {
		return "", 0, false
	}
	typ, count, body, after, ok := d.resolve(offset, depth)
	if !ok {
		return "", 0, false
	}
	if typ != typeMap {
		next, ok = d.skipValue(offset, depth)
		return "", next, ok
	}
	cur := body
	for range count {
		key, valOff, ok := d.readString(cur, depth+1)
		if !ok {
			return "", 0, false
		}
		if bytesEqualString(key, "iso_code") {
			raw, n2, ok := d.readString(valOff, depth+1)
			if !ok {
				// Non-string iso_code: skip cleanly if possible.
				n2, ok = d.skipValue(valOff, depth+1)
				if !ok {
					return "", 0, false
				}
				cur = n2
				continue
			}
			if iso, valid := internCountryCode(raw); valid {
				code = iso
				// If we came via a pointer, we already know the caller's next offset.
				if after != 0 {
					return code, after, true
				}
			}
			cur = n2
		} else {
			n2, ok := d.skipValue(valOff, depth+1)
			if !ok {
				return "", 0, false
			}
			cur = n2
		}
	}
	if after != 0 {
		return code, after, true
	}
	return code, cur, true
}

func internCountryCode(b []byte) (string, bool) {
	if len(b) != 2 {
		return "", false
	}
	c0, ok0 := upperASCII(b[0])
	c1, ok1 := upperASCII(b[1])
	if !ok0 || !ok1 {
		return "", false
	}
	return isoCodes[c0-'A'][c1-'A'], true
}

func upperASCII(c byte) (byte, bool) {
	if c >= 'A' && c <= 'Z' {
		return c, true
	}
	if c >= 'a' && c <= 'z' {
		return c - ('a' - 'A'), true
	}
	return 0, false
}

func bytesEqualString(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := range len(b) {
		if b[i] != s[i] {
			return false
		}
	}
	return true
}
