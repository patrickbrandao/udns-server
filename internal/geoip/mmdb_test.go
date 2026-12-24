package geoip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// mmdbBuilder constructs valid MaxMind DB v2 binary files in pure Go for testing.
type mmdbBuilder struct {
	ipVersion    uint16
	recordSize   uint16
	majorVersion uint16
	minorVersion uint16
	databaseType string
	buildEpoch   uint64

	nodes   []builderNode
	data    []byte
	entries []builderEntry
}

type builderNode struct {
	left, right uint32 // bit 31 clear = internal node index; bit 31 set = data offset | dataBit; emptySentinel = no data
}

type builderEntry struct {
	prefix     netip.Prefix
	dataOffset uint32
}

const (
	emptySentinel = ^uint32(0)
	dataBit       = uint32(1) << 31
)

func newMMDBBuilder(ipVersion, recordSize uint16) *mmdbBuilder {
	return &mmdbBuilder{
		ipVersion:    ipVersion,
		recordSize:   recordSize,
		majorVersion: 2,
		minorVersion: 0,
		databaseType: "udns-Test-Country",
		buildEpoch:   1700000000,
	}
}

func (b *mmdbBuilder) addData(raw []byte) uint32 {
	off := uint32(len(b.data)) //nolint:gosec // G115: test builder data is small
	b.data = append(b.data, raw...)
	return off
}

func (b *mmdbBuilder) addPrefix(cidr string, raw []byte) {
	p := netip.MustParsePrefix(cidr)
	off := b.addData(raw)
	b.entries = append(b.entries, builderEntry{prefix: p, dataOffset: off})
}

func (b *mmdbBuilder) addPrefixAt(cidr string, dataOffset uint32) {
	p := netip.MustParsePrefix(cidr)
	b.entries = append(b.entries, builderEntry{prefix: p, dataOffset: dataOffset})
}

func (b *mmdbBuilder) insert(bits []byte, bitLen int, dataOffset uint32) {
	if len(b.nodes) == 0 {
		b.nodes = append(b.nodes, builderNode{left: emptySentinel, right: emptySentinel})
	}
	if bitLen == 0 {
		b.nodes[0].left = dataBit | dataOffset
		b.nodes[0].right = dataBit | dataOffset
		return
	}
	nodeIdx := uint32(0)
	for i := range bitLen {
		bit := (bits[i/8] >> uint(7-(i%8))) & 1
		last := i == bitLen-1
		cur := b.nodes[nodeIdx].left
		if bit != 0 {
			cur = b.nodes[nodeIdx].right
		}
		if last {
			if bit == 0 {
				b.nodes[nodeIdx].left = dataBit | dataOffset
			} else {
				b.nodes[nodeIdx].right = dataBit | dataOffset
			}
			return
		}
		if cur == emptySentinel || (cur&dataBit) != 0 {
			nextIdx := uint32(len(b.nodes)) //nolint:gosec // G115: test builder tree is small
			b.nodes = append(b.nodes, builderNode{left: cur, right: cur})
			if bit == 0 {
				b.nodes[nodeIdx].left = nextIdx
			} else {
				b.nodes[nodeIdx].right = nextIdx
			}
			nodeIdx = nextIdx
			continue
		}
		nodeIdx = cur
	}
}

func (b *mmdbBuilder) build() []byte {
	b.nodes = []builderNode{{left: emptySentinel, right: emptySentinel}}
	for _, e := range b.entries {
		addr := e.prefix.Addr()
		if b.ipVersion == 6 {
			if addr.Is4() {
				// IPv4 lives under ::/96 in an IPv6 MMDB tree.
				var buf [16]byte
				a4 := addr.As4()
				copy(buf[12:], a4[:])
				b.insert(buf[:], 96+e.prefix.Bits(), e.dataOffset)
			} else {
				a6 := addr.As16()
				b.insert(a6[:], e.prefix.Bits(), e.dataOffset)
			}
		} else {
			a4 := addr.As4()
			b.insert(a4[:], e.prefix.Bits(), e.dataOffset)
		}
	}

	nodeCount := uint32(len(b.nodes)) //nolint:gosec // G115: test builder tree is small
	resolve := func(v uint32) uint32 {
		if v == emptySentinel {
			return nodeCount
		}
		if (v & dataBit) != 0 {
			return nodeCount + dataSeparatorSize + (v &^ dataBit)
		}
		return v
	}

	var out []byte
	for _, n := range b.nodes {
		l, r := resolve(n.left), resolve(n.right)
		switch b.recordSize {
		case 24:
			out = append(out,
				byte((l>>16)&0xFF), byte((l>>8)&0xFF), byte(l&0xFF),
				byte((r>>16)&0xFF), byte((r>>8)&0xFF), byte(r&0xFF),
			)
		case 28:
			mid := (byte((l>>24)&0x0F) << 4) | byte((r>>24)&0x0F)
			out = append(out,
				byte((l>>16)&0xFF), byte((l>>8)&0xFF), byte(l&0xFF),
				mid,
				byte((r>>16)&0xFF), byte((r>>8)&0xFF), byte(r&0xFF),
			)
		case 32:
			out = binary.BigEndian.AppendUint32(out, l)
			out = binary.BigEndian.AppendUint32(out, r)
		default:
			panic("unsupported test record size")
		}
	}
	// 16-byte data section separator.
	out = append(out, make([]byte, dataSeparatorSize)...)
	out = append(out, b.data...)
	out = append(out, metadataMarker...)
	out = append(out, b.encodeMetadata(nodeCount)...)
	return out
}

func (b *mmdbBuilder) encodeMetadata(nodeCount uint32) []byte {
	pairs := [][2][]byte{
		{encString("binary_format_major_version"), encUint16(b.majorVersion)},
		{encString("binary_format_minor_version"), encUint16(b.minorVersion)},
		{encString("node_count"), encUint32(nodeCount)},
		{encString("record_size"), encUint16(b.recordSize)},
		{encString("ip_version"), encUint16(b.ipVersion)},
		{encString("database_type"), encString(b.databaseType)},
		{encString("build_epoch"), encUint64(b.buildEpoch)},
		// Extra metadata fields like real MaxMind files have (languages array, description map).
		{encString("languages"), encArray(encString("en"), encString("pt-BR"))},
		{encString("description"), encMap([][2][]byte{{encString("en"), encString("Test GeoIP DB")}})},
	}
	return encMap(pairs)
}

func encHeader(typ byte, size uint32) []byte {
	var out []byte
	var sizeField byte
	var extra []byte
	switch {
	case size < 29:
		sizeField = byte(size)
	case size < 285:
		sizeField = 29
		extra = []byte{byte(size - 29)}
	case size < 65821:
		sizeField = 30
		v := size - 285
		extra = []byte{byte(v >> 8), byte(v)}
	default:
		sizeField = 31
		v := size - 65821
		extra = []byte{byte((v >> 16) & 0xFF), byte((v >> 8) & 0xFF), byte(v & 0xFF)}
	}
	if typ >= 7 {
		out = append(out, sizeField, typ-7)
	} else {
		out = append(out, (typ<<5)|sizeField)
	}
	return append(out, extra...)
}

func encString(s string) []byte {
	return append(encHeader(typeString, uint32(len(s))), s...) //nolint:gosec // G115: test string length
}

func encBytes(p []byte) []byte {
	return append(encHeader(typeBytes, uint32(len(p))), p...) //nolint:gosec // G115: test slice length
}

func encUint16(v uint16) []byte {
	switch {
	case v == 0:
		return encHeader(typeUint16, 0)
	case v <= 0xFF:
		return append(encHeader(typeUint16, 1), byte(v))
	default:
		return append(encHeader(typeUint16, 2), byte(v>>8), byte(v&0xFF))
	}
}

func encUint32(v uint32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	i := 0
	for i < 4 && buf[i] == 0 {
		i++
	}
	return append(encHeader(typeUint32, uint32(4-i)), buf[i:]...) //nolint:gosec // G115: 0 <= 4-i <= 4
}

func encUint64(v uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	i := 0
	for i < 8 && buf[i] == 0 {
		i++
	}
	return append(encHeader(typeUint64, uint32(8-i)), buf[i:]...) //nolint:gosec // G115: 0 <= 8-i <= 8
}

func encInt32(v int32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(v)) //nolint:gosec // G115: two's-complement wire encoding
	return append(encHeader(typeInt32, 4), buf[:]...)
}

func encDouble(v float64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], math.Float64bits(v))
	return append(encHeader(typeDouble, 8), buf[:]...)
}

func encFloat(v float32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], math.Float32bits(v))
	return append(encHeader(typeFloat, 4), buf[:]...)
}

func encBool(v bool) []byte {
	if v {
		return encHeader(typeBoolean, 1)
	}
	return encHeader(typeBoolean, 0)
}

func encUint128(hi, lo uint64) []byte {
	var buf [16]byte
	binary.BigEndian.PutUint64(buf[:8], hi)
	binary.BigEndian.PutUint64(buf[8:], lo)
	return append(encHeader(typeUint128, 16), buf[:]...)
}

func encArray(elems ...[]byte) []byte {
	out := encHeader(typeArray, uint32(len(elems))) //nolint:gosec // G115: test array length
	for _, e := range elems {
		out = append(out, e...)
	}
	return out
}

func encMap(pairs [][2][]byte) []byte {
	out := encHeader(typeMap, uint32(len(pairs))) //nolint:gosec // G115: test map length
	for _, p := range pairs {
		out = append(out, p[0]...)
		out = append(out, p[1]...)
	}
	return out
}

func encPointer(offset uint32) []byte {
	switch {
	case offset < 2048:
		ctrl := (typePointer << 5) | byte((offset>>8)&0x07)
		return []byte{ctrl, byte(offset & 0xFF)}
	case offset < 526336:
		v := offset - 2048
		ctrl := (typePointer << 5) | (1 << 3) | byte((v>>16)&0x07)
		return []byte{ctrl, byte((v >> 8) & 0xFF), byte(v & 0xFF)}
	case offset < 134744064:
		v := offset - 526336
		ctrl := (typePointer << 5) | (2 << 3) | byte((v>>24)&0x07)
		return []byte{ctrl, byte((v >> 16) & 0xFF), byte((v >> 8) & 0xFF), byte(v & 0xFF)}
	default:
		ctrl := byte((typePointer << 5) | (3 << 3))
		return binary.BigEndian.AppendUint32([]byte{ctrl}, offset)
	}
}

func encCountryRecord(iso string) []byte {
	return encMap([][2][]byte{
		{encString("country"), encMap([][2][]byte{
			{encString("geoname_id"), encUint32(3469034)},
			{encString("iso_code"), encString(iso)},
			{encString("is_in_european_union"), encBool(iso == "DE")},
		})},
	})
}

func TestMMDBRecordSizesAndIPVersions(t *testing.T) {
	for _, recSize := range []uint16{24, 28, 32} {
		for _, ipVer := range []uint16{4, 6} {
			b := newMMDBBuilder(ipVer, recSize)
			b.addPrefix("198.51.100.0/24", encCountryRecord("BR"))
			b.addPrefix("203.0.113.0/24", encCountryRecord("us")) // lowercase normalized to US
			// Registered country fallback when country is absent.
			b.addPrefix("192.0.2.0/24", encMap([][2][]byte{
				{encString("registered_country"), encMap([][2][]byte{
					{encString("iso_code"), encString("JP")},
				})},
			}))
			// Country takes precedence over registered_country regardless of map key order.
			b.addPrefix("10.0.0.0/8", encMap([][2][]byte{
				{encString("registered_country"), encMap([][2][]byte{{encString("iso_code"), encString("US")}})},
				{encString("country"), encMap([][2][]byte{{encString("iso_code"), encString("DE")}})},
			}))
			// Empty/invalid country.iso_code falls back to registered_country.iso_code.
			b.addPrefix("172.16.0.0/12", encMap([][2][]byte{
				{encString("country"), encMap([][2][]byte{{encString("iso_code"), encString("INVALID")}})},
				{encString("registered_country"), encMap([][2][]byte{{encString("iso_code"), encString("FR")}})},
			}))
			if ipVer == 6 {
				b.addPrefix("2001:db8:1::/48", encCountryRecord("GB"))
				b.addPrefix("2001:db8:2::/48", encMap([][2][]byte{
					{encString("continent"), encMap([][2][]byte{{encString("code"), encString("EU")}})},
					{encString("registered_country"), encMap([][2][]byte{{encString("iso_code"), encString("PT")}})},
				}))
			}

			db, err := Parse(b.build())
			if err != nil {
				t.Fatalf("ipVer=%d recSize=%d: Parse failed: %v", ipVer, recSize, err)
			}
			meta := db.Metadata()
			if meta.MajorVersion != 2 || meta.RecordSize != recSize || meta.IPVersion != ipVer || meta.DatabaseType != "udns-Test-Country" || meta.BuildEpoch != 1700000000 {
				t.Fatalf("unexpected metadata: %+v", meta)
			}

			cases := []struct {
				ip   string
				want string
				ok   bool
			}{
				{"198.51.100.42", "BR", true},
				{"::ffff:198.51.100.42", "BR", true}, // IPv4-in-IPv6 unmapped
				{"203.0.113.1", "US", true},
				{"192.0.2.99", "JP", true},
				{"10.1.2.3", "DE", true},
				{"172.16.5.5", "FR", true},
				{"8.8.8.8", "", false},
			}
			if ipVer == 6 {
				cases = append(cases,
					struct {
						ip   string
						want string
						ok   bool
					}{"2001:db8:1::1234", "GB", true},
					struct {
						ip   string
						want string
						ok   bool
					}{"2001:db8:2::abcd", "PT", true},
					struct {
						ip   string
						want string
						ok   bool
					}{"2001:db8:99::1", "", false},
				)
			} else {
				cases = append(cases, struct {
					ip   string
					want string
					ok   bool
				}{"2001:db8:1::1", "", false})
			}

			for _, tc := range cases {
				got, ok := db.Country(netip.MustParseAddr(tc.ip))
				if ok != tc.ok || got != tc.want {
					t.Errorf("ipVer=%d recSize=%d ip=%s: got (%q, %v), want (%q, %v)", ipVer, recSize, tc.ip, got, ok, tc.want, tc.ok)
				}
			}
		}
	}
}

func TestMMDBDataTypesPointersAndSizes(t *testing.T) {
	b := newMMDBBuilder(6, 28)

	// Shared strings & sub-map referenced via pointers.
	countryKeyOff := b.addData(encString("country"))
	isoKeyOff := b.addData(encString("iso_code"))
	brValOff := b.addData(encString("BR"))
	subMapOff := b.addData(encMap([][2][]byte{
		{encPointer(isoKeyOff), encPointer(brValOff)},
	}))
	// Chained pointer: ptr -> ptr -> subMap.
	chainedPtrOff := b.addData(encPointer(subMapOff))

	// Put rich extra MMDB types before country so skipValue is exercised across all types.
	longStr := strings.Repeat("x", 300) // triggers sizeField == 30 (285..65820)
	medStr := strings.Repeat("y", 40)   // triggers sizeField == 29 (29..284)
	richRec := encMap([][2][]byte{
		{encString("dbl"), encDouble(3.14159)},
		{encString("flt"), encFloat(2.5)},
		{encString("raw"), encBytes([]byte{1, 2, 3, 4})},
		{encString("i32"), encInt32(-42)},
		{encString("u16"), encUint16(0)},
		{encString("u32"), encUint32(123456)},
		{encString("u64"), encUint64(9999999999)},
		{encString("u128"), encUint128(1, 2)},
		{encString("flag_t"), encBool(true)},
		{encString("flag_f"), encBool(false)},
		{encString("arr"), encArray(encString(medStr), encString(longStr), encMap([][2][]byte{{encString("k"), encUint16(7)}}))},
		{encPointer(countryKeyOff), encPointer(chainedPtrOff)},
	})
	b.addPrefix("198.51.100.0/24", richRec)

	// Push data section past 2048 bytes to exercise ptrSize == 1.
	b.addData(encBytes(make([]byte, 2100)))
	farISOOff := b.addData(encString("CA"))
	farRec := encMap([][2][]byte{
		{encString("country"), encMap([][2][]byte{
			{encString("iso_code"), encPointer(farISOOff)},
		})},
	})
	b.addPrefix("2001:db8:cafe::/48", farRec)

	// Non-map country field + non-string iso_code should be skipped cleanly.
	weirdRec := encMap([][2][]byte{
		{encString("country"), encUint32(42)},
		{encString("registered_country"), encMap([][2][]byte{
			{encString("iso_code"), encUint16(99)},
		})},
	})
	b.addPrefix("203.0.113.0/24", weirdRec)

	db, err := Parse(b.build())
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if code, ok := db.Country(netip.MustParseAddr("198.51.100.1")); !ok || code != "BR" {
		t.Fatalf("rich record: got (%q, %v), want (BR, true)", code, ok)
	}
	if code, ok := db.Country(netip.MustParseAddr("2001:db8:cafe::1")); !ok || code != "CA" {
		t.Fatalf("far pointer record: got (%q, %v), want (CA, true)", code, ok)
	}
	if code, ok := db.Country(netip.MustParseAddr("203.0.113.1")); ok || code != "" {
		t.Fatalf("weird record: got (%q, %v), want (\"\", false)", code, ok)
	}
	// Invalid addr and nil DB.
	if code, ok := db.Country(netip.Addr{}); ok || code != "" {
		t.Fatalf("invalid addr: got (%q, %v)", code, ok)
	}
	var nilDB *DB
	if code, ok := nilDB.Country(netip.MustParseAddr("1.2.3.4")); ok || code != "" {
		t.Fatalf("nil db: got (%q, %v)", code, ok)
	}
	if m := nilDB.Metadata(); m != (Metadata{}) {
		t.Fatalf("nil db metadata: %+v", m)
	}
}

func TestMMDBZeroAllocs(t *testing.T) {
	b := newMMDBBuilder(6, 28)
	b.addPrefix("198.51.100.0/24", encCountryRecord("BR"))
	b.addPrefix("2001:db8:1::/48", encCountryRecord("DE"))
	db, err := Parse(b.build())
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	ip4 := netip.MustParseAddr("198.51.100.7")
	ip6 := netip.MustParseAddr("2001:db8:1::7")
	ip4in6 := netip.MustParseAddr("::ffff:198.51.100.7")
	miss := netip.MustParseAddr("203.0.113.9")

	for name, addr := range map[string]netip.Addr{
		"ipv4_hit":  ip4,
		"ipv6_hit":  ip6,
		"ipv4in6":   ip4in6,
		"ipv4_miss": miss,
	} {
		allocs := testing.AllocsPerRun(1000, func() {
			_, _ = db.Country(addr)
		})
		if allocs != 0 {
			t.Errorf("%s: Country allocated %.2f allocs/op, want 0", name, allocs)
		}
	}
}

func TestMMDBOpenErrorsAndSymlink(t *testing.T) {
	dir := t.TempDir()
	b := newMMDBBuilder(6, 24)
	b.addPrefix("198.51.100.0/24", encCountryRecord("BR"))
	realFile := filepath.Join(dir, "real.mmdb")
	if err := os.WriteFile(realFile, b.build(), 0o600); err != nil {
		t.Fatal(err)
	}
	linkFile := filepath.Join(dir, "current.mmdb")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatal(err)
	}

	// Symlink must be followed for atomic database swaps.
	db, err := Open(linkFile)
	if err != nil {
		t.Fatalf("Open(symlink): %v", err)
	}
	if code, ok := db.Country(netip.MustParseAddr("198.51.100.1")); !ok || code != "BR" {
		t.Fatalf("got (%q, %v), want (BR, true)", code, ok)
	}

	// Opening a directory must fail with ErrInvalidFormat.
	if _, err := Open(dir); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("Open(dir) = %v, want ErrInvalidFormat", err)
	}

	// Missing file returns os.ErrNotExist.
	if _, err := Open(filepath.Join(dir, "missing.mmdb")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Open(missing) = %v, want os.ErrNotExist", err)
	}

	// Opening a named pipe (FIFO) or a symlink to a FIFO must fail immediately via os.Stat
	// with ErrInvalidFormat without blocking in os.Open.
	fifoPath := filepath.Join(dir, "pipe.mmdb")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	fifoLink := filepath.Join(dir, "pipe-link.mmdb")
	if err := os.Symlink(fifoPath, fifoLink); err != nil {
		t.Fatalf("Symlink(fifo): %v", err)
	}
	for _, p := range []string{fifoPath, fifoLink} {
		done := make(chan error, 1)
		go func() {
			_, openErr := Open(p)
			done <- openErr
		}()
		select {
		case err := <-done:
			if !errors.Is(err, ErrInvalidFormat) {
				t.Fatalf("Open(%s) = %v, want ErrInvalidFormat", p, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("Open(%s) blocked on FIFO instead of failing pre-open", p)
		}
	}
}

func TestMMDBCorruptAndMalformed(t *testing.T) {
	// 1. Missing marker / short file.
	if _, err := Parse(nil); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("Parse(nil) = %v, want ErrInvalidFormat", err)
	}
	if _, err := Parse([]byte("not an mmdb file")); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("Parse(garbage) = %v, want ErrInvalidFormat", err)
	}

	// 2. Unsupported major version.
	b := newMMDBBuilder(4, 24)
	b.majorVersion = 3
	if _, err := Parse(b.build()); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("major=3: got %v, want ErrUnsupportedVersion", err)
	}

	// 3. Invalid record_size.
	b = newMMDBBuilder(4, 24)
	raw := b.build()
	// Rebuild metadata with record_size=20.
	idx := bytes.LastIndex(raw, metadataMarker)
	badMeta := encMap([][2][]byte{
		{encString("binary_format_major_version"), encUint16(2)},
		{encString("node_count"), encUint32(1)},
		{encString("record_size"), encUint16(20)},
		{encString("ip_version"), encUint16(4)},
	})
	if _, err := Parse(append(bytes.Clone(raw[:idx+len(metadataMarker)]), badMeta...)); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("record_size=20: got %v, want ErrInvalidFormat", err)
	}

	// 4. Invalid ip_version.
	badIPVer := encMap([][2][]byte{
		{encString("binary_format_major_version"), encUint16(2)},
		{encString("node_count"), encUint32(1)},
		{encString("record_size"), encUint16(24)},
		{encString("ip_version"), encUint16(5)},
	})
	if _, err := Parse(append(bytes.Clone(raw[:idx+len(metadataMarker)]), badIPVer...)); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("ip_version=5: got %v, want ErrInvalidFormat", err)
	}

	// 5. node_count == 0.
	zeroNodes := encMap([][2][]byte{
		{encString("binary_format_major_version"), encUint16(2)},
		{encString("node_count"), encUint32(0)},
		{encString("record_size"), encUint16(24)},
		{encString("ip_version"), encUint16(4)},
	})
	if _, err := Parse(append(bytes.Clone(raw[:idx+len(metadataMarker)]), zeroNodes...)); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("node_count=0: got %v, want ErrCorrupt", err)
	}

	// 6. Missing required metadata fields.
	missingMeta := encMap([][2][]byte{
		{encString("binary_format_major_version"), encUint16(2)},
	})
	if _, err := Parse(append(bytes.Clone(raw[:idx+len(metadataMarker)]), missingMeta...)); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("missing metadata: got %v, want ErrInvalidFormat", err)
	}

	// 7. Corrupt 16-byte separator.
	b = newMMDBBuilder(4, 24)
	b.addPrefix("10.0.0.0/8", encCountryRecord("BR"))
	corruptSep := b.build()
	// Tree has len(b.nodes)*6 bytes; corrupt first byte of separator.
	corruptSep[len(b.nodes)*6] = 0xFF
	if _, err := Parse(corruptSep); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt separator: got %v, want ErrCorrupt", err)
	}

	// 8. Truncated tree (node_count larger than file).
	hugeNodes := encMap([][2][]byte{
		{encString("binary_format_major_version"), encUint16(2)},
		{encString("node_count"), encUint32(999999)},
		{encString("record_size"), encUint16(24)},
		{encString("ip_version"), encUint16(4)},
	})
	if _, err := Parse(append(bytes.Clone(raw[:idx+len(metadataMarker)]), hugeNodes...)); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("huge node_count: got %v, want ErrCorrupt", err)
	}

	// 9. Self-referential pointer loop in data section must terminate safely and return ("", false).
	loopBuilder := newMMDBBuilder(4, 24)
	loopOff := loopBuilder.addData(encPointer(0)) // offset 0 points to offset 0
	loopBuilder.addPrefixAt("10.0.0.0/8", loopOff)
	loopDB, err := Parse(loopBuilder.build())
	if err != nil {
		t.Fatalf("Parse(loop): %v", err)
	}
	if code, ok := loopDB.Country(netip.MustParseAddr("10.1.2.3")); ok || code != "" {
		t.Fatalf("pointer loop: got (%q, %v), want (\"\", false)", code, ok)
	}

	// 10. Pointer into separator (< 16) or out of bounds (> len(dataSection)) returns ("", false).
	oobBuilder := newMMDBBuilder(4, 24)
	oobBuilder.addPrefix("10.0.0.0/8", encCountryRecord("BR"))
	oobRaw := oobBuilder.build()
	// Overwrite root node left record (3 bytes) to point to node_count + 5 (inside separator).
	sepPtr := uint32(len(oobBuilder.nodes)) + 5 //nolint:gosec // G115: test tree size
	oobRaw[0], oobRaw[1], oobRaw[2] = byte((sepPtr>>16)&0xFF), byte((sepPtr>>8)&0xFF), byte(sepPtr&0xFF)
	// Overwrite root node right record to point way past dataSection.
	farPtr := uint32(len(oobBuilder.nodes)) + 99999 //nolint:gosec // G115: test tree size
	oobRaw[3], oobRaw[4], oobRaw[5] = byte((farPtr>>16)&0xFF), byte((farPtr>>8)&0xFF), byte(farPtr&0xFF)
	oobDB, err := Parse(oobRaw)
	if err != nil {
		t.Fatalf("Parse(oob): %v", err)
	}
	if _, ok := oobDB.Country(netip.MustParseAddr("10.0.0.1")); ok {
		t.Fatal("separator pointer should return false")
	}
	if _, ok := oobDB.Country(netip.MustParseAddr("200.0.0.1")); ok {
		t.Fatal("out-of-bounds pointer should return false")
	}

	// 11. Tree node cycle (node 0 left & right both point to 0): walkBits exhausts all 32 bits and returns false.
	cycBuilder := newMMDBBuilder(4, 24)
	cycBuilder.addPrefix("10.0.0.0/8", encCountryRecord("BR"))
	cycRaw := cycBuilder.build()
	for i := range 6 {
		cycRaw[i] = 0 // left=0, right=0
	}
	cycDB, err := Parse(cycRaw)
	if err != nil {
		t.Fatalf("Parse(cycle): %v", err)
	}
	if _, ok := cycDB.Country(netip.MustParseAddr("10.0.0.1")); ok {
		t.Fatal("tree cycle should return false")
	}

	// 12. Invalid metadata field types & malformed metadata shapes.
	badMetas := [][]byte{
		encString("not a map"),
		encMap([][2][]byte{{encUint16(1), encUint16(2)}}), // non-string key
		encMap([][2][]byte{{encString("binary_format_major_version"), encString("two")}}),
		encMap([][2][]byte{{encString("binary_format_minor_version"), encString("zero")}}),
		encMap([][2][]byte{{encString("node_count"), encString("ten")}}),
		encMap([][2][]byte{{encString("record_size"), encString("24")}}),
		encMap([][2][]byte{{encString("ip_version"), encString("6")}}),
		encMap([][2][]byte{{encString("database_type"), encUint32(1)}}),
		encMap([][2][]byte{{encString("build_epoch"), encString("now")}}),
		encMap([][2][]byte{{encString("extra"), []byte{0x00, 0xFF}}}), // invalid extended type
	}
	prefix := bytes.Clone(raw[:idx+len(metadataMarker)])
	for i, bm := range badMetas {
		if _, err := Parse(append(bytes.Clone(prefix), bm...)); err == nil {
			t.Errorf("badMetas[%d]: expected error, got nil", i)
		}
	}
}

func TestMMDBDecoderEdgeCases(t *testing.T) {
	// Pointer sizes 2 and 3, sizeField 31, end marker, container rejection, depth limit, step budget, invalid ISO chars.
	d := dataDecoder{buf: []byte{
		// ptrSize=2 pointing to 526336
		(typePointer << 5) | (2 << 3), 0, 0, 0,
		// ptrSize=3 pointing to 0x00000004
		(typePointer << 5) | (3 << 3), 0, 0, 0, 4,
		// sizeField=31 (bytes, size = 65821)
		(typeBytes << 5) | 31, 0, 0, 0,
		// end_marker (extended type 6 -> typ 13)
		0x00, typeEndMarker - 7,
		// container (extended type 5 -> typ 12)
		0x00, typeContainer - 7,
	}}
	typ, size, next, ok := d.readHeader(0)
	if !ok || typ != typePointer || size != 526336 || next != 4 {
		t.Fatalf("ptrSize=2: got (%d, %d, %d, %v)", typ, size, next, ok)
	}
	typ, size, next, ok = d.readHeader(4)
	if !ok || typ != typePointer || size != 4 || next != 9 {
		t.Fatalf("ptrSize=3: got (%d, %d, %d, %v)", typ, size, next, ok)
	}
	typ, size, next, ok = d.readHeader(9)
	if !ok || typ != typeBytes || size != 65821 || next != 13 {
		t.Fatalf("sizeField=31: got (%d, %d, %d, %v)", typ, size, next, ok)
	}
	// skipValue on truncated bytes fails.
	if _, ok := d.skipValue(9, 0); ok {
		t.Fatal("truncated bytes skipValue should fail")
	}
	// skipValue on endMarker succeeds.
	if n, ok := d.skipValue(13, 0); !ok || n != 15 {
		t.Fatalf("endMarker skipValue: got (%d, %v)", n, ok)
	}
	// skipValue on container fails.
	if _, ok := d.skipValue(15, 0); ok {
		t.Fatal("container skipValue should fail")
	}
	// Depth overflow fails cleanly.
	if _, ok := d.skipValue(13, maxDecodeDepth+1); ok {
		t.Fatal("exceeding maxDecodeDepth should fail")
	}
	// Truncated header / extended / sizeField 29, 30, 31 / pointer.
	for _, trunc := range [][]byte{
		{},
		{typePointer << 5},          // ptrSize=0 missing byte
		{0x00},                      // extended missing type byte
		{(typeString << 5) | 29},    // sizeField=29 missing byte
		{(typeString << 5) | 30, 0}, // sizeField=30 missing byte
		{(typeString << 5) | 31, 0}, // sizeField=31 missing bytes
	} {
		td := dataDecoder{buf: trunc}
		if _, _, _, ok := td.readHeader(0); ok {
			t.Errorf("truncated %x should fail", trunc)
		}
	}
	// internCountryCode rejects digits / symbols.
	for _, bad := range []string{"", "B", "BRA", "1A", "A1", "B-"} {
		if _, ok := internCountryCode([]byte(bad)); ok {
			t.Errorf("internCountryCode(%q) should fail", bad)
		}
	}
	// Malformed records in extractCountryCode (truncated country submap, truncated registered_country, non-map record).
	for _, rawRec := range [][]byte{
		encString("not a map"),
		encMap([][2][]byte{{encUint16(1), encString("x")}}),
		append(encHeader(typeMap, 1), encString("country")...),
		append(encHeader(typeMap, 1), encString("registered_country")...),
		append(encHeader(typeMap, 1), encString("other")...),
		encMap([][2][]byte{{encString("country"), append(encHeader(typeMap, 1), encString("iso_code")...)}}),
		encMap([][2][]byte{{encString("country"), append(encHeader(typeMap, 1), encString("other")...)}}),
	} {
		if code, ok := extractCountryCode(rawRec, 0); ok || code != "" {
			t.Errorf("extractCountryCode(%x) = (%q, %v), want empty", rawRec, code, ok)
		}
	}
}

func TestMMDBDefaultZeroPrefixIPv6(t *testing.T) {
	// A /0 prefix in an IPv6 DB covers ::/96 as well, so ipv4Start resolves directly to data.
	b := newMMDBBuilder(6, 24)
	b.addPrefix("::/0", encCountryRecord("ZZ"))
	db, err := Parse(b.build())
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if code, ok := db.Country(netip.MustParseAddr("1.2.3.4")); !ok || code != "ZZ" {
		t.Fatalf("ipv4 under ::/0: got (%q, %v), want (ZZ, true)", code, ok)
	}
	if code, ok := db.Country(netip.MustParseAddr("2001:db8::1")); !ok || code != "ZZ" {
		t.Fatalf("ipv6 under ::/0: got (%q, %v), want (ZZ, true)", code, ok)
	}
}

func FuzzParseMMDB(f *testing.F) {
	b4 := newMMDBBuilder(4, 24)
	b4.addPrefix("198.51.100.0/24", encCountryRecord("BR"))
	f.Add(b4.build())

	b6 := newMMDBBuilder(6, 28)
	b6.addPrefix("198.51.100.0/24", encCountryRecord("US"))
	b6.addPrefix("2001:db8::/32", encCountryRecord("DE"))
	f.Add(b6.build())

	b32 := newMMDBBuilder(6, 32)
	b32.addPrefix("10.0.0.0/8", encCountryRecord("JP"))
	f.Add(b32.build())

	f.Add([]byte("\xab\xcd\xefMaxMind.com"))

	addrs := []netip.Addr{
		netip.MustParseAddr("198.51.100.1"),
		netip.MustParseAddr("10.0.0.1"),
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("::ffff:198.51.100.1"),
		netip.MustParseAddr("::"),
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		db, err := Parse(data)
		if err != nil {
			return
		}
		for _, ip := range addrs {
			code, ok := db.Country(ip)
			if ok {
				if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
					t.Fatalf("invalid country code %q returned for %s", code, ip)
				}
			}
		}
	})
}

func TestCountryPrefixAndWatcher(t *testing.T) {
	b := newMMDBBuilder(6, 28)
	b.addPrefix("198.51.100.0/24", encCountryRecord("BR"))
	b.addPrefix("203.0.113.0/25", encCountryRecord("US"))
	b.addPrefix("2001:db8:abcd::/48", encCountryRecord("DE"))
	raw := b.build()

	db, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	var nilDB *DB
	if c, bits, ok := nilDB.CountryPrefix(netip.MustParseAddr("198.51.100.1")); ok || c != "" || bits != 0 {
		t.Fatalf("nil DB CountryPrefix = (%q, %d, %v), want empty", c, bits, ok)
	}
	if _, _, ok := db.CountryPrefix(netip.Addr{}); ok {
		t.Fatal("invalid Addr should not match")
	}

	cases := []struct {
		ip       string
		wantCode string
		wantBits int
		wantOK   bool
	}{
		{"198.51.100.42", "BR", 24, true},
		{"::ffff:198.51.100.42", "BR", 24, true},
		{"203.0.113.10", "US", 25, true},
		{"2001:db8:abcd::1", "DE", 48, true},
		{"192.0.2.1", "", 0, false},
	}
	for _, tc := range cases {
		code, bits, ok := db.CountryPrefix(netip.MustParseAddr(tc.ip))
		if ok != tc.wantOK || code != tc.wantCode || (tc.wantOK && bits != tc.wantBits) {
			t.Errorf("CountryPrefix(%s) = (%q, %d, %v), want (%q, %d, %v)",
				tc.ip, code, bits, ok, tc.wantCode, tc.wantBits, tc.wantOK)
		}
	}

	// IPv4-only MMDB tree.
	b4 := newMMDBBuilder(4, 24)
	b4.addPrefix("198.51.100.0/24", encCountryRecord("JP"))
	db4, err := Parse(b4.build())
	if err != nil {
		t.Fatalf("Parse v4: %v", err)
	}
	if code, bits, ok := db4.CountryPrefix(netip.MustParseAddr("198.51.100.9")); !ok || code != "JP" || bits != 24 {
		t.Fatalf("v4 CountryPrefix = (%q, %d, %v), want (JP, 24, true)", code, bits, ok)
	}
	if _, _, ok := db4.CountryPrefix(netip.MustParseAddr("2001:db8::1")); ok {
		t.Fatal("v4 tree should not match IPv6")
	}

	// Zero allocations on hot path.
	addr4 := netip.MustParseAddr("198.51.100.42")
	allocs := testing.AllocsPerRun(100, func() {
		c, bits, ok := db.CountryPrefix(addr4)
		if !ok || c != "BR" || bits != 24 {
			t.Fatalf("unexpected (%q, %d, %v)", c, bits, ok)
		}
	})
	if allocs != 0 {
		t.Errorf("CountryPrefix allocs = %v, want 0", allocs)
	}

	// Watcher.CountryPrefix.
	var nilWatcher *Watcher
	if c, bits, ok := nilWatcher.CountryPrefix(addr4); ok || c != "" || bits != 0 {
		t.Fatalf("nil Watcher CountryPrefix = (%q, %d, %v)", c, bits, ok)
	}
	path := filepath.Join(t.TempDir(), "geo.mmdb")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	w := NewWatcher(WatcherOptions{File: path, PollInterval: time.Hour})
	if err := w.Reload(); err != nil {
		t.Fatalf("Watcher.Reload: %v", err)
	}
	if c, bits, ok := w.CountryPrefix(addr4); !ok || c != "BR" || bits != 24 {
		t.Fatalf("Watcher.CountryPrefix = (%q, %d, %v), want (BR, 24, true)", c, bits, ok)
	}
}
