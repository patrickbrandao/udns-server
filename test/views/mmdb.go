package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// MaxMind DB v2 format constants for building real country MMDB files without network access (D-0044).
const (
	mmdbDataSeparatorSize = 16
	mmdbEmptySentinel     = ^uint32(0)
	mmdbDataBit           = uint32(1) << 31

	mmdbTypeString = 2
	mmdbTypeUint16 = 5
	mmdbTypeUint32 = 6
	mmdbTypeMap    = 7
	mmdbTypeUint64 = 9
	mmdbTypeArray  = 11
)

var mmdbMetadataMarker = []byte{0xAB, 0xCD, 0xEF, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'}

type mmdbNode struct {
	left, right uint32
}

type mmdbEntry struct {
	prefix     netip.Prefix
	dataOffset uint32
}

// mmdbBuilder constructs valid MaxMind DB v2 country databases in pure Go.
type mmdbBuilder struct {
	ipVersion    uint16
	recordSize   uint16
	databaseType string
	buildEpoch   uint64

	nodes        []mmdbNode
	data         []byte
	entries      []mmdbEntry
	countryCache map[string]uint32
}

func newMMDBBuilder() *mmdbBuilder {
	return &mmdbBuilder{
		ipVersion:    6,
		recordSize:   24,
		databaseType: "udns-E2E-Country",
		buildEpoch:   1700000000,
		countryCache: map[string]uint32{},
	}
}

// addCountry maps a CIDR prefix to an ISO 3166-1 alpha-2 country code.
func (b *mmdbBuilder) addCountry(cidr, isoCode string) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return fmt.Errorf("parse CIDR %q: %w", cidr, err)
	}
	iso := strings.ToUpper(strings.TrimSpace(isoCode))
	if len(iso) != 2 {
		return fmt.Errorf("invalid ISO country code %q", isoCode)
	}
	off, ok := b.countryCache[iso]
	if !ok {
		raw := mmdbEncMap([][2][]byte{
			{
				mmdbEncString("country"),
				mmdbEncMap([][2][]byte{
					{mmdbEncString("iso_code"), mmdbEncString(iso)},
				}),
			},
		})
		off = uint32(len(b.data)) //nolint:gosec // G115: synthetic test database is small
		b.data = append(b.data, raw...)
		b.countryCache[iso] = off
	}
	b.entries = append(b.entries, mmdbEntry{prefix: p.Masked(), dataOffset: off})
	return nil
}

func (b *mmdbBuilder) insert(bits []byte, bitLen int, dataOffset uint32) {
	if len(b.nodes) == 0 {
		b.nodes = append(b.nodes, mmdbNode{left: mmdbEmptySentinel, right: mmdbEmptySentinel})
	}
	if bitLen == 0 {
		b.nodes[0].left = mmdbDataBit | dataOffset
		b.nodes[0].right = mmdbDataBit | dataOffset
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
				b.nodes[nodeIdx].left = mmdbDataBit | dataOffset
			} else {
				b.nodes[nodeIdx].right = mmdbDataBit | dataOffset
			}
			return
		}
		if cur == mmdbEmptySentinel || (cur&mmdbDataBit) != 0 {
			nextIdx := uint32(len(b.nodes)) //nolint:gosec // G115: synthetic test tree is small
			b.nodes = append(b.nodes, mmdbNode{left: cur, right: cur})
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
	b.nodes = []mmdbNode{{left: mmdbEmptySentinel, right: mmdbEmptySentinel}}
	for _, e := range b.entries {
		addr := e.prefix.Addr()
		if addr.Is4() {
			var buf [16]byte
			a4 := addr.As4()
			copy(buf[12:], a4[:])
			b.insert(buf[:], 96+e.prefix.Bits(), e.dataOffset)
		} else {
			a6 := addr.As16()
			b.insert(a6[:], e.prefix.Bits(), e.dataOffset)
		}
	}

	nodeCount := uint32(len(b.nodes)) //nolint:gosec // G115: synthetic test tree is small
	resolve := func(v uint32) uint32 {
		if v == mmdbEmptySentinel {
			return nodeCount
		}
		if (v & mmdbDataBit) != 0 {
			return nodeCount + mmdbDataSeparatorSize + (v &^ mmdbDataBit)
		}
		return v
	}

	out := make([]byte, 0, len(b.nodes)*6+mmdbDataSeparatorSize+len(b.data)+256)
	for _, n := range b.nodes {
		l, r := resolve(n.left), resolve(n.right)
		out = append(out,
			byte((l>>16)&0xFF), byte((l>>8)&0xFF), byte(l&0xFF),
			byte((r>>16)&0xFF), byte((r>>8)&0xFF), byte(r&0xFF),
		)
	}
	out = append(out, make([]byte, mmdbDataSeparatorSize)...)
	out = append(out, b.data...)
	out = append(out, mmdbMetadataMarker...)
	out = append(out, b.encodeMetadata(nodeCount)...)
	return out
}

func (b *mmdbBuilder) encodeMetadata(nodeCount uint32) []byte {
	pairs := [][2][]byte{
		{mmdbEncString("binary_format_major_version"), mmdbEncUint16(2)},
		{mmdbEncString("binary_format_minor_version"), mmdbEncUint16(0)},
		{mmdbEncString("node_count"), mmdbEncUint32(nodeCount)},
		{mmdbEncString("record_size"), mmdbEncUint16(b.recordSize)},
		{mmdbEncString("ip_version"), mmdbEncUint16(b.ipVersion)},
		{mmdbEncString("database_type"), mmdbEncString(b.databaseType)},
		{mmdbEncString("build_epoch"), mmdbEncUint64(b.buildEpoch)},
		{mmdbEncString("languages"), mmdbEncArray(mmdbEncString("en"))},
		{mmdbEncString("description"), mmdbEncMap([][2][]byte{{mmdbEncString("en"), mmdbEncString("udns-server E2E GeoIP DB")}})},
	}
	return mmdbEncMap(pairs)
}

func mmdbEncHeader(typ byte, size uint32) []byte {
	var out []byte
	var sizeField byte
	var extra []byte
	switch {
	case size < 29:
		sizeField = byte(size)
	case size < 285:
		sizeField = 29
		extra = []byte{byte(size - 29)}
	default:
		sizeField = 30
		v := size - 285
		extra = []byte{byte((v >> 8) & 0xFF), byte(v & 0xFF)}
	}
	if typ >= 7 {
		out = append(out, sizeField, typ-7)
	} else {
		out = append(out, (typ<<5)|sizeField)
	}
	return append(out, extra...)
}

func mmdbEncString(s string) []byte {
	return append(mmdbEncHeader(mmdbTypeString, uint32(len(s))), s...) //nolint:gosec // G115: short metadata/country strings
}

func mmdbEncUint16(v uint16) []byte {
	switch {
	case v == 0:
		return mmdbEncHeader(mmdbTypeUint16, 0)
	case v <= 0xFF:
		return append(mmdbEncHeader(mmdbTypeUint16, 1), byte(v))
	default:
		return append(mmdbEncHeader(mmdbTypeUint16, 2), byte(v>>8), byte(v&0xFF))
	}
}

func mmdbEncUint32(v uint32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	i := 0
	for i < 4 && buf[i] == 0 {
		i++
	}
	return append(mmdbEncHeader(mmdbTypeUint32, uint32(4-i)), buf[i:]...) //nolint:gosec // G115: 0 <= 4-i <= 4
}

func mmdbEncUint64(v uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	i := 0
	for i < 8 && buf[i] == 0 {
		i++
	}
	return append(mmdbEncHeader(mmdbTypeUint64, uint32(8-i)), buf[i:]...) //nolint:gosec // G115: 0 <= 8-i <= 8
}

func mmdbEncMap(pairs [][2][]byte) []byte {
	out := mmdbEncHeader(mmdbTypeMap, uint32(len(pairs))) //nolint:gosec // G115: small map
	for _, p := range pairs {
		out = append(out, p[0]...)
		out = append(out, p[1]...)
	}
	return out
}

func mmdbEncArray(items ...[]byte) []byte {
	out := mmdbEncHeader(mmdbTypeArray, uint32(len(items))) //nolint:gosec // G115: small array
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

// writeMMDBFile parses comma-separated "CIDR=CC" entries and atomically writes an MMDB v2 file.
func writeMMDBFile(path, spec string, epoch uint64) error {
	b := newMMDBBuilder()
	if epoch > 0 {
		b.buildEpoch = epoch
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		cidr, cc, ok := strings.Cut(part, "=")
		if !ok {
			return fmt.Errorf("invalid MMDB entry %q (want CIDR=CC)", part)
		}
		if err := b.addCountry(cidr, cc); err != nil {
			return err
		}
	}
	return writeFileAtomic(path, b.build(), 0o644)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: test temp directory
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil { //nolint:gosec // G306: test data file
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil { //nolint:gosec // G703: explicit test output path
		_ = os.Remove(tmp) //nolint:gosec // G703: explicit test temp path
		return fmt.Errorf("rename %s -> %s: %w", tmp, path, err)
	}
	return nil
}
