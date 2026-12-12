package log

import (
	"math"
	"strconv"
	"time"
	"unicode/utf8"
)

// timeLayout is the layout of the field "time": UTC with microseconds, fixed width.
const timeLayout = "2006-01-02T15:04:05.000000Z07:00"

// redacted replaces the value of a field whose key names a secret.
const redacted = "[redacted]"

// secretSuffixes are the key endings whose values are never written.
var secretSuffixes = []string{
	"password", "passwd", "secret", "token", "authorization", "cookie", "private_key", "api_key",
}

// reservedKeys are written by the logger itself. A field with one of these keys is
// written with a "_" prefix, so that the JSON object has no repeated key.
var reservedKeys = []string{"time", "level", "type", "msg", "server"}

// appendJSON appends the record as one JSON object, without a line break.
func appendJSON(dst []byte, r *record, server string) []byte {
	dst = append(dst, `{"time":"`...)
	dst = r.time.UTC().AppendFormat(dst, timeLayout)
	dst = append(dst, `","level":"`...)
	dst = append(dst, r.level.String()...)
	dst = append(dst, `","type":"`...)
	dst = append(dst, r.typ.String()...)
	dst = append(dst, `","msg":`...)
	dst = appendJSONString(dst, r.msg)
	dst = append(dst, `,"server":`...)
	dst = appendJSONString(dst, server)
	for i := range r.fields {
		f := &r.fields[i]
		dst = append(dst, ',')
		if isReserved(f.Key) {
			// Reserved keys are plain ASCII: no escaping is needed.
			dst = append(dst, `"_`...)
			dst = append(dst, f.Key...)
			dst = append(dst, '"')
		} else {
			dst = appendJSONString(dst, f.Key)
		}
		dst = append(dst, ':')
		if isSecretKey(f.Key) {
			dst = appendJSONString(dst, redacted)
			continue
		}
		dst = appendValue(dst, f)
	}
	return append(dst, '}')
}

func appendValue(dst []byte, f *Field) []byte {
	switch f.kind {
	case kindString:
		return appendJSONString(dst, f.str)
	case kindInt:
		return strconv.AppendInt(dst, toInt(f.num), 10)
	case kindUint:
		return strconv.AppendUint(dst, f.num, 10)
	case kindFloat:
		return appendFloat(dst, math.Float64frombits(f.num))
	case kindBool:
		return strconv.AppendBool(dst, f.num != 0)
	case kindDuration:
		return appendFloat(dst, float64(toInt(f.num))/float64(time.Millisecond))
	case kindTime:
		dst = append(dst, '"')
		dst = time.Unix(toInt(f.num), toInt(f.num2)).UTC().AppendFormat(dst, time.RFC3339Nano)
		return append(dst, '"')
	case kindIPv4, kindIPv6:
		dst = append(dst, '"')
		dst = f.addr().AppendTo(dst)
		return append(dst, '"')
	}
	return append(dst, "null"...)
}

func appendFloat(dst []byte, v float64) []byte {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return append(dst, "null"...)
	}
	return strconv.AppendFloat(dst, v, 'f', -1, 64)
}

func isReserved(key string) bool {
	for _, k := range reservedKeys {
		if key == k {
			return true
		}
	}
	return false
}

// isSecretKey reports whether key ends, in any case, with one of secretSuffixes.
func isSecretKey(key string) bool {
	for _, s := range secretSuffixes {
		if len(key) >= len(s) && equalFoldASCII(key[len(key)-len(s):], s) {
			return true
		}
	}
	return false
}

// equalFoldASCII compares s with lower, which is lowercase ASCII, ignoring ASCII case.
func equalFoldASCII(s, lower string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

const hexDigits = "0123456789abcdef"

// Characters escaped beyond what JSON requires: the line and paragraph separators
// break some line-based readers.
const (
	lineSeparator      = 0x2028
	paragraphSeparator = 0x2029
)

// escapedReplacement is the JSON escape of U+FFFD, written for invalid UTF-8.
const escapedReplacement = `\` + `ufffd`

// appendJSONString appends s as a JSON string. Invalid UTF-8 becomes U+FFFD, and U+2028
// and U+2029 are escaped, so the output is valid JSON and valid UTF-8.
func appendJSONString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' {
				i++
				continue
			}
			dst = append(dst, s[start:i]...)
			switch c {
			case '"', '\\':
				dst = append(dst, '\\', c)
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			dst = append(dst, s[start:i]...)
			dst = append(dst, escapedReplacement...)
			i += size
			start = i
			continue
		}
		if r == lineSeparator || r == paragraphSeparator {
			dst = append(dst, s[start:i]...)
			dst = append(dst, '\\', 'u', '2', '0', '2', hexDigits[r&0xf])
			i += size
			start = i
			continue
		}
		i += size
	}
	dst = append(dst, s[start:]...)
	return append(dst, '"')
}
