package dns

import (
	"encoding/hex"
	"strconv"
	"strings"
)

// nameLayout says where the names are in the data of a type of record: after fixed bytes
// and character strings, and before the rest.
type nameLayout struct {
	prefix  int // bytes before the first string or name
	strings int // character strings (RFC 1035, section 3.3) before the first name
	names   int // names, one after the other
	suffix  int // bytes after the last name; anyLength when they may be any number
	// compress says whether the names may be compressed when writing: only in the types
	// of RFC 1035 (RFC 3597, section 4).
	compress bool
}

const anyLength = -1

// layoutOf returns the layout of the types whose data may come with compressed names: the
// ones of RFC 1035, and those that RFC 3597, section 4, asks a receiver to decompress too.
// In every other type that has names, compression is forbidden, and the data stays as it is.
func layoutOf(t Type) (nameLayout, bool) {
	switch t {
	case TypeNS, TypeMD, TypeMF, TypeCNAME, TypeMB, TypeMG, TypeMR, TypePTR:
		return nameLayout{names: 1, compress: true}, true
	case TypeSOA:
		return nameLayout{names: 2, suffix: 20, compress: true}, true
	case TypeMINFO:
		return nameLayout{names: 2, compress: true}, true
	case TypeMX:
		return nameLayout{prefix: 2, names: 1, compress: true}, true
	case TypeRP:
		return nameLayout{names: 2}, true
	case TypeAFSDB, TypeRT:
		return nameLayout{prefix: 2, names: 1}, true
	case TypeSIG:
		return nameLayout{prefix: 18, names: 1, suffix: anyLength}, true
	case TypePX:
		return nameLayout{prefix: 2, names: 2}, true
	case TypeNXT:
		return nameLayout{names: 1, suffix: anyLength}, true
	case TypeSRV:
		return nameLayout{prefix: 6, names: 1}, true
	case TypeNAPTR:
		return nameLayout{prefix: 4, strings: 3, names: 1}, true
	default:
		return nameLayout{}, false
	}
}

// firstName returns where the first name begins in the data at msg[off:end], or false when
// the data is shorter than that.
func (l nameLayout) firstName(msg []byte, off, end int) (int, bool) {
	off += l.prefix
	for range l.strings {
		if off >= end {
			return 0, false
		}
		off += 1 + int(msg[off])
	}
	return off, off <= end
}

// suffixFits reports whether n bytes can follow the last name.
func (l nameLayout) suffixFits(n int) bool { return l.suffix == anyLength || l.suffix == n }

// checkData checks the names in the data of a record of type t, at msg[off:end]. Empty data
// is valid for any type: it is how DNS UPDATE names a whole set (RFC 2136, section 2.4).
func checkData(msg []byte, off, end int, t Type, cost *nameCost) error {
	l, ok := layoutOf(t)
	if !ok || off == end {
		return nil
	}
	if off, ok = l.firstName(msg, off, end); !ok {
		return errRDataFormat
	}
	for range l.names {
		var err error
		if _, off, err = readName(msg, off, end, nil, cost); err != nil {
			return err
		}
	}
	if !l.suffixFits(end - off) {
		return errRDataFormat
	}
	return nil
}

// expandData returns a copy of the data at msg[off:end], with its names uncompressed, or false
// when it is not data that checkData accepts.
func expandData(msg []byte, off, end int, t Type) ([]byte, bool) {
	l, ok := layoutOf(t)
	if !ok || off == end {
		return append(make([]byte, 0, end-off), msg[off:end]...), true
	}
	first, ok := l.firstName(msg, off, end)
	if !ok {
		return nil, false
	}
	data := append(make([]byte, 0, end-off), msg[off:first]...)
	var buf nameBuffer
	off = first
	for range l.names {
		n, next, err := readName(msg, off, end, &buf, nil)
		if err != nil {
			return nil, false
		}
		data = append(append(data, buf[:n]...), 0)
		off = next
	}
	return append(data, msg[off:end]...), l.suffixFits(end - off)
}

// AppendUnknownData appends data to dst in the text form that fits any type (RFC 3597,
// section 5): \#, the length and the bytes in hexadecimal.
func AppendUnknownData(dst, data []byte) []byte {
	dst = append(dst, `\# `...)
	dst = strconv.AppendInt(dst, int64(len(data)), 10)
	if len(data) == 0 {
		return dst
	}
	return hex.AppendEncode(append(dst, ' '), data)
}

// ParseUnknownData reads the form that AppendUnknownData writes. The hexadecimal digits may
// be in several words, each with whole bytes.
func ParseUnknownData(s string) ([]byte, error) {
	words := strings.FieldsFuncSeq(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
	var data []byte
	i, size := 0, 0
	for word := range words {
		var err error
		switch i {
		case 0:
			if word != `\#` {
				return nil, ErrUnknownData
			}
		case 1:
			var n uint64
			// ParseUint takes no sign.
			if n, err = strconv.ParseUint(word, 10, 16); err != nil || 2*int(n) > len(s) {
				return nil, ErrUnknownData
			}
			size = int(n)
			data = make([]byte, 0, size)
		default:
			if len(word)%2 != 0 || len(word)/2 > size-len(data) {
				return nil, ErrUnknownData
			}
			if data, err = hex.AppendDecode(data, []byte(word)); err != nil {
				return nil, ErrUnknownData
			}
		}
		i++
	}
	if i < 2 || len(data) != size {
		return nil, ErrUnknownData
	}
	return data, nil
}
