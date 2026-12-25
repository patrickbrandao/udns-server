package dns

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"iter"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// fieldKind is how a field is written, in the message and in text.
type fieldKind uint8

const (
	kindUint8 fieldKind = iota
	kindUint16
	kindUint32
	kindTime      // 32 bits, as a date (RFC 4034, section 3.2)
	kindAlgorithm // of DNSSEC: a number, read also as a name (RFC 4034, appendix A.1)
	kindType      // of a record
	kindName      // not compressed
	kindIPv4
	kindIPv6
	kindTag         // of CAA: its length and its letters and digits
	kindSalt        // of NSEC3: its length and its bytes, in hexadecimal
	kindHash        // of NSEC3: its length and its bytes, in Base32
	kindString      // a single character-string (RFC 1035, section 3.3)
	kindCertType    // of CERT (RFC 4398)
	kindDSYNCScheme // of DSYNC (RFC 9859): NOTIFY (1) or uint8
	kindEUI48       // 6-byte EUI-48 (RFC 7043)
	kindEUI64       // 8-byte EUI-64 (RFC 7043)
	kindNodeID      // 8-byte NodeID / Locator64 (RFC 6742)

	// The ones below take the rest of the data.

	kindStrings       // one or more character strings
	kindValue         // of CAA: one string of any length
	kindNonEmptyValue // of URI: one non-empty string
	kindHex           // one byte or more, in hexadecimal
	kindBase64        // one byte or more, in Base64
	kindTypes         // bit maps of types (RFC 4034, section 4.1.2)
	kindParams        // of SVCB
	kindLOC           // of LOC (RFC 1876)
	kindAPL           // of APL (RFC 3123)
	kindIPSECKEY      // of IPSECKEY (RFC 4025)
	kindHIP           // of HIP (RFC 8005)
	kindAMTRELAY      // of AMTRELAY (RFC 8777)
)

// size checks the field at the start of data and returns its length.
func (k fieldKind) size(data []byte) (int, error) {
	fixed := 0
	switch k {
	case kindUint8, kindAlgorithm, kindDSYNCScheme:
		fixed = 1
	case kindUint16, kindType, kindCertType:
		fixed = 2
	case kindUint32, kindTime, kindIPv4:
		fixed = 4
	case kindEUI48:
		fixed = 6
	case kindEUI64, kindNodeID:
		fixed = 8
	case kindIPv6:
		fixed = 16
	case kindTag, kindSalt, kindHash, kindString:
		if len(data) == 0 {
			return 0, errDataShort
		}
		fixed = 1 + int(data[0])
	case kindName:
		n, ok := plainName(data)
		if !ok {
			return 0, errName
		}
		return n + 1, nil
	case kindStrings:
		return len(data), checkStrings(data)
	case kindValue:
		return len(data), nil
	case kindNonEmptyValue:
		if len(data) == 0 {
			return 0, errDataShort
		}
		return len(data), nil
	case kindHex, kindBase64:
		if len(data) == 0 {
			return 0, errDataShort
		}
		return len(data), nil
	case kindTypes:
		return len(data), checkBitmaps(data)
	case kindParams:
		return len(data), checkParams(data)
	case kindLOC:
		return len(data), checkLOC(data)
	case kindAPL:
		return len(data), checkAPL(data)
	case kindIPSECKEY:
		return len(data), checkIPSECKEY(data)
	case kindHIP:
		return len(data), checkHIP(data)
	case kindAMTRELAY:
		return len(data), checkAMTRELAY(data)
	}
	if len(data) < fixed {
		return 0, errDataShort
	}
	switch {
	case k == kindTag && !isTag(data[1:fixed]):
		return 0, errTag
	case k == kindHash && fixed == 1:
		return 0, errHash
	}
	return fixed, nil
}

// appendText appends a field that size accepted to dst, in text.
func (k fieldKind) appendText(dst, data []byte) []byte {
	switch k {
	case kindUint8, kindAlgorithm:
		return strconv.AppendUint(dst, uint64(data[0]), 10)
	case kindDSYNCScheme:
		return appendDSYNCSchemeText(dst, data[0])
	case kindUint16, kindCertType:
		return strconv.AppendUint(dst, uint64(binary.BigEndian.Uint16(data)), 10)
	case kindEUI48, kindEUI64:
		return appendEUIText(dst, data)
	case kindNodeID:
		return appendNodeIDText(dst, data)
	case kindString:
		return appendQuoted(dst, data[1:])
	case kindUint32:
		return strconv.AppendUint(dst, uint64(binary.BigEndian.Uint32(data)), 10)
	case kindTime:
		return time.Unix(int64(binary.BigEndian.Uint32(data)), 0).UTC().AppendFormat(dst, timeLayout)
	case kindType:
		return append(dst, Type(binary.BigEndian.Uint16(data)).String()...)
	case kindName:
		return append(dst, Name{wire: string(data[:len(data)-1])}.String()...)
	case kindIPv4, kindIPv6:
		return appendAddr(dst, data)
	case kindTag:
		return append(dst, data[1:]...)
	case kindSalt:
		if len(data) == 1 {
			return append(dst, '-')
		}
		return hex.AppendEncode(dst, data[1:])
	case kindHash:
		return append(dst, strings.ToLower(base32Hex.EncodeToString(data[1:]))...)
	case kindStrings:
		for i := 0; i < len(data); i += 1 + int(data[i]) {
			if i > 0 {
				dst = append(dst, ' ')
			}
			dst = appendQuoted(dst, data[i+1:][:data[i]])
		}
		return dst
	case kindValue, kindNonEmptyValue:
		return appendQuoted(dst, data)
	case kindHex:
		return hex.AppendEncode(dst, data)
	case kindBase64:
		return base64.StdEncoding.AppendEncode(dst, data)
	case kindTypes:
		return appendTypeNames(dst, data)
	case kindLOC:
		return appendLOCText(dst, data)
	case kindAPL:
		return appendAPLText(dst, data)
	case kindIPSECKEY:
		return appendIPSECKEYText(dst, data)
	case kindHIP:
		return appendHIPText(dst, data)
	case kindAMTRELAY:
		return appendAMTRELAYText(dst, data)
	default:
		return appendParamsText(dst, data)
	}
}

const timeLayout = "20060102150405"

var base32Hex = base32.HexEncoding.WithPadding(base32.NoPadding)

// dataParser reads the fields of the data of one record in text.
type dataParser struct {
	scanner
	origin Name
}

// word returns the next word, which must be there and not be in quotes.
func (p *dataParser) word() (string, error) {
	w, ok, err := p.next()
	switch {
	case err != nil:
		return "", err
	case !ok:
		return "", errMissing
	case w.quoted:
		return "", errQuoted
	}
	return w.text, nil
}

// words returns the rest of the words as one, of which there must be at least one: spaces do
// not matter in hexadecimal and in Base64.
func (p *dataParser) words() (string, error) {
	first, err := p.word()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(first)
	for {
		w, ok, err := p.next()
		switch {
		case err != nil:
			return "", err
		case !ok:
			return b.String(), nil
		case w.quoted:
			return "", errQuoted
		}
		b.WriteString(w.text)
	}
}

// end checks that there are no more words.
func (p *dataParser) end() error {
	if _, ok, err := p.next(); err != nil || !ok {
		return err
	}
	return errExtra
}

// field reads a field of kind k and appends it to dst.
func (p *dataParser) field(dst []byte, k fieldKind) ([]byte, error) {
	switch k {
	case kindString:
		w, ok, err := p.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errMissing
		}
		start := len(dst)
		if dst, err = appendDecoded(append(dst, 0), w.text); err != nil {
			return nil, err
		}
		n := len(dst) - start - 1
		if n > 255 {
			return nil, errString
		}
		dst[start] = uint8(n & 0xff)
		return dst, nil
	case kindStrings:
		return p.strings(dst)
	case kindValue, kindNonEmptyValue:
		w, ok, err := p.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errMissing
		}
		before := len(dst)
		dst, err = appendDecoded(dst, w.text)
		if err != nil {
			return nil, err
		}
		if k == kindNonEmptyValue && len(dst) == before {
			return nil, errMissing
		}
		return dst, nil
	case kindLOC:
		return p.parseLOC(dst)
	case kindAPL:
		return p.parseAPL(dst)
	case kindIPSECKEY:
		return p.parseIPSECKEY(dst)
	case kindHIP:
		return p.parseHIP(dst)
	case kindAMTRELAY:
		return p.parseAMTRELAY(dst)
	case kindHex:
		s, err := p.words()
		if err != nil {
			return nil, err
		}
		if dst, err = hex.AppendDecode(dst, []byte(s)); err != nil {
			return nil, errHex
		}
		return dst, nil
	case kindBase64:
		s, err := p.words()
		if err != nil {
			return nil, err
		}
		if dst, err = base64.StdEncoding.Strict().AppendDecode(dst, []byte(s)); err != nil {
			return nil, errBase64
		}
		return dst, nil
	case kindTypes:
		return p.types(dst)
	case kindParams:
		return p.params(dst)
	}
	s, err := p.word()
	if err != nil {
		return nil, err
	}
	switch k {
	case kindUint16:
		return appendUint16Text(dst, s)
	case kindCertType:
		return appendCertType(dst, s)
	case kindDSYNCScheme:
		return appendDSYNCScheme(dst, s)
	case kindEUI48:
		return appendEUI(dst, s, 6)
	case kindEUI64:
		return appendEUI(dst, s, 8)
	case kindNodeID:
		return appendNodeID(dst, s)
	case kindUint32:
		v, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return nil, errUint32
		}
		return binary.BigEndian.AppendUint32(dst, uint32(v)), nil
	case kindTime:
		return appendTime(dst, s)
	case kindAlgorithm:
		if len(s) <= maxAlgorithmName {
			if v, ok := algorithms[upper(s)]; ok {
				return append(dst, v), nil
			}
		}
		v, err := strconv.ParseUint(s, 10, 8)
		if err != nil {
			return nil, errAlgorithm
		}
		return append(dst, uint8(v)), nil
	case kindType:
		t, err := ParseType(s)
		if err != nil {
			return nil, err
		}
		return binary.BigEndian.AppendUint16(dst, uint16(t)), nil
	case kindName:
		n, err := ParseRelativeName(s, p.origin)
		if err != nil {
			return nil, err
		}
		return n.AppendWire(dst), nil
	case kindIPv4, kindIPv6:
		return appendAddrBytes(dst, s, k)
	case kindTag:
		if len(s) > 255 || !isTag(s) {
			return nil, errTag
		}
		return append(append(dst, uint8(len(s)&0xff)), s...), nil
	case kindSalt:
		return appendSalt(dst, s)
	case kindHash:
		return appendHash(dst, s)
	default: // kindUint8
		v, err := strconv.ParseUint(s, 10, 8)
		if err != nil {
			return nil, errUint8
		}
		return append(dst, uint8(v)), nil
	}
}

func appendUint16Text(dst []byte, s string) ([]byte, error) {
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return nil, errUint16
	}
	return binary.BigEndian.AppendUint16(dst, uint16(v)), nil
}

// algorithms has the names of the DNSSEC algorithms (RFC 4034, appendix A.1; RFC 5155, section
// 2; RFC 6605; and the registry that they created).
var algorithms = map[string]uint8{
	"RSAMD5": 1, "DH": 2, "DSA": 3, "ECC": 4, "RSASHA1": 5, "DSA-NSEC3-SHA1": 6, "RSASHA1-NSEC3-SHA1": 7,
	"RSASHA256": 8, "RSASHA512": 10, "ECC-GOST": 12, "ECDSAP256SHA256": 13, "ECDSAP384SHA384": 14,
	"ED25519": 15, "ED448": 16, "INDIRECT": 252, "PRIVATEDNS": 253, "PRIVATEOID": 254,
}

const maxAlgorithmName = len("RSASHA1-NSEC3-SHA1")

// appendTime reads seconds since 1970, or 14 digits with a date and a time. The field has 32
// bits, which end in 2106.
func appendTime(dst []byte, s string) ([]byte, error) {
	if len(s) == len(timeLayout) {
		t, err := time.Parse(timeLayout, s)
		if err != nil {
			return nil, errTime
		}
		seconds := t.Unix()
		if seconds < 0 || seconds > 1<<32-1 {
			return nil, errTime
		}
		return binary.BigEndian.AppendUint32(dst, uint32(seconds)), nil
	}
	seconds, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return nil, errTime
	}
	return binary.BigEndian.AppendUint32(dst, uint32(seconds)), nil
}

// appendAddrBytes reads an address of the family of k.
func appendAddrBytes(dst []byte, s string, k fieldKind) ([]byte, error) {
	a, err := netip.ParseAddr(s)
	if k == kindIPv4 {
		if err != nil || !a.Is4() {
			return nil, errIPv4
		}
	} else if err != nil || !a.Is6() || a.Zone() != "" {
		return nil, errIPv6
	}
	return append(dst, a.AsSlice()...), nil
}

// appendAddr writes an address: an IPv6 one as in RFC 5952.
func appendAddr(dst, data []byte) []byte {
	a, _ := netip.AddrFromSlice(data)
	return a.AppendTo(dst)
}

func isTag[T string | []byte](s T) bool {
	for i := range len(s) {
		if c := lower(s[i]); !isDigit(c) && (c < 'a' || c > 'z') {
			return false
		}
	}
	return len(s) > 0
}

func appendSalt(dst []byte, s string) ([]byte, error) {
	if s == "-" {
		return append(dst, 0), nil
	}
	if len(s) > 2*255 {
		return nil, errSalt
	}
	dst = append(dst, uint8(len(s)/2&0xff))
	dst, err := hex.AppendDecode(dst, []byte(s))
	if err != nil {
		return nil, errSalt
	}
	return dst, nil
}

func appendHash(dst []byte, s string) ([]byte, error) {
	if len(s) > base32Hex.EncodedLen(255) {
		return nil, errHash
	}
	s = upper(s)
	hash, err := base32Hex.DecodeString(s)
	// The decoder ignores the bits that are left over: they have to be zero.
	if err != nil || len(hash) == 0 || base32Hex.EncodeToString(hash) != s {
		return nil, errHash
	}
	return append(append(dst, uint8(len(hash)&0xff)), hash...), nil
}

// strings reads the rest of the words as character strings (RFC 1035, section 3.3).
func (p *dataParser) strings(dst []byte) ([]byte, error) {
	for count := 0; ; count++ {
		w, ok, err := p.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			if count == 0 {
				return nil, errMissing
			}
			return dst, nil
		}
		start := len(dst)
		if dst, err = appendDecoded(append(dst, 0), w.text); err != nil {
			return nil, err
		}
		n := len(dst) - start - 1
		if n > 255 {
			return nil, errString
		}
		dst[start] = uint8(n & 0xff)
	}
}

func checkStrings(data []byte) error {
	if len(data) == 0 {
		return errDataShort
	}
	for len(data) > 0 {
		size := 1 + int(data[0])
		if size > len(data) {
			return errDataShort
		}
		data = data[size:]
	}
	return nil
}

// bitmapLen is the largest length of the bit map of one window of 256 types.
const bitmapLen = 32

// types reads the rest of the words as types, in any order, and appends their bit maps.
func (p *dataParser) types(dst []byte) ([]byte, error) {
	var windows [256][bitmapLen]byte
	for {
		w, ok, err := p.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		t, err := ParseType(w.text)
		switch {
		case w.quoted:
			return nil, errQuoted
		case err != nil:
			return nil, err
		case isMeta(t) && t != TypeNXNAME:
			return nil, errMetaType
		}
		windows[t>>8][t&0xff/8] |= 0x80 >> (t % 8)
	}
	for i := range windows {
		size := bitmapLen
		for size > 0 && windows[i][size-1] == 0 {
			size--
		}
		if size > 0 {
			dst = append(dst, uint8(i&0xff), uint8(size&0xff))
			dst = append(dst, windows[i][:size]...)
		}
	}
	return dst, nil
}

// checkBitmaps checks the form of the bit maps of types, which has only one way to write a
// given set: the windows in order, without empty ones, and without zeros at the end.
func checkBitmaps(data []byte) error {
	last := -1
	for len(data) > 0 {
		if len(data) < 2 {
			return errBitmap
		}
		window, size := int(data[0]), int(data[1])
		if window <= last || size < 1 || size > bitmapLen || len(data) < 2+size || data[1+size] == 0 {
			return errBitmap
		}
		for t := range windowTypes(window, data[2:2+size]) {
			if isMeta(t) && t != TypeNXNAME {
				return errMetaType
			}
		}
		last, data = window, data[2+size:]
	}
	return nil
}

// windowTypes goes through the types in the bit map of one window.
func windowTypes(window int, bitmap []byte) iter.Seq[Type] {
	return func(yield func(Type) bool) {
		for i, bits := range bitmap {
			for bit := range 8 {
				if bits&(0x80>>bit) != 0 && !yield(Type((window<<8|i<<3|bit)&0xffff)) {
					return
				}
			}
		}
	}
}

func appendTypeNames(dst, data []byte) []byte {
	start := len(dst)
	for len(data) > 0 {
		size := 2 + int(data[1])
		for t := range windowTypes(int(data[0]), data[2:size]) {
			if len(dst) > start {
				dst = append(dst, ' ')
			}
			dst = append(dst, t.String()...)
		}
		data = data[size:]
	}
	return dst
}
