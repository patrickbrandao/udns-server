package log

import (
	"bytes"
	"math"
	"strconv"
	"time"
	"unicode/utf8"
)

// timeLayout is the layout of the field "time": UTC with microseconds, fixed width.
const timeLayout = "2006-01-02T15:04:05.000000Z07:00"

// MaxRecordSize is the largest JSON line, in bytes, without the line break. A longer
// record is cut: its last string value is shortened, the fields after it are left out,
// and the field "truncated":true is added at the end. Destinations with a smaller
// limit, such as syslog over UDP, cut the record the same way.
const MaxRecordSize = 64 << 10

// cutMargin is more than the bytes a string cut short may leave unused: the quotes and
// the largest escape.
const cutMargin = 2 + maxEscape

// truncatedMark ends a record that was cut.
const truncatedMark = `,"truncated":true}`

// redacted replaces the value of a field whose key names a secret.
const redacted = "[redacted]"

// Keys are compared with the lists below after they are lowercased and their "-", "_",
// "." and spaces are removed, so that "Private-Key", "private_key" and "privateKey"
// are the same key.
var (
	// secretSuffixes are the key endings whose values are never written. "key" covers
	// api_key, x-api-key, secret_key, private_key, tsig_key, master_key, dnssec_key and
	// the like.
	secretSuffixes = []string{
		"password", "passwd", "passphrase", "pwd", "secret", "secrets", "token", "tokens",
		"authorization", "bearer", "cookie", "cookies", "session", "sessionid", "csrf",
		"key", "credential", "credentials",
	}
	// secretParts are secret anywhere in the key, such as in password_hash.
	secretParts = []string{"password", "passwd", "passphrase", "privatekey", "secretkey", "credential"}
)

// maxSecretKey is the longest key compared with the lists above. A longer key is
// treated as a secret: no real key is that long.
const maxSecretKey = 128

// reservedKeys are written by the logger itself. A field with one of these keys is
// written with a "_" prefix.
var reservedKeys = []string{"time", "level", "type", "msg", "server", "truncated"}

// keySpan is the position of an encoded field key in the output.
type keySpan struct{ start, end int }

// encoder encodes records as JSON. It keeps scratch space between records, so that
// encoding does not allocate once warmed up. It is not safe for concurrent use.
type encoder struct {
	keys []keySpan
	// secret caches isSecretKey for short keys: the same few keys come again and again.
	secret map[string]bool
}

// Limits of the cache of isSecretKey: keys longer than maxCachedKey are not cached, and
// the cache is emptied when it reaches maxCachedKeys.
const (
	maxCachedKey  = 64
	maxCachedKeys = 4096
)

// isSecret is isSecretKey, through the cache.
func (enc *encoder) isSecret(key string) bool {
	if len(key) > maxCachedKey {
		return isSecretKey(key)
	}
	if v, ok := enc.secret[key]; ok {
		return v
	}
	v := isSecretKey(key)
	switch {
	case enc.secret == nil:
		enc.secret = make(map[string]bool)
	case len(enc.secret) >= maxCachedKeys:
		clear(enc.secret)
	}
	enc.secret[key] = v
	return v
}

// appendJSON appends the record as one JSON object, without a line break, within
// MaxRecordSize.
func appendJSON(dst []byte, e *event, server string) []byte {
	var enc encoder
	return enc.encode(dst, e, server, MaxRecordSize)
}

// encode appends the record as one JSON object of at most limit bytes. Keys are unique:
// a key used by the logger gets a "_" prefix, and a key repeated by the fields gets a
// "_2", "_3"... suffix.
func (enc *encoder) encode(dst []byte, e *event, server string, limit int) []byte {
	start := len(dst)
	enc.keys = enc.keys[:0]
	dst = append(dst, `{"time":"`...)
	dst = e.time.UTC().AppendFormat(dst, timeLayout)
	dst = append(dst, `","level":"`...)
	dst = append(dst, e.level.String()...)
	dst = append(dst, `","type":"`...)
	dst = append(dst, e.typ.String()...)
	dst = append(dst, `","msg":`...)
	// Strings are written within the room left plus a margin, so that a huge string
	// costs no more than the limit, and a string cut short always makes the record pass
	// the limit; cutJSON then cuts it properly and adds the mark.
	dst = appendJSONStringMax(dst, e.msg, limit+cutMargin)
	dst = append(dst, `,"server":`...)
	dst = appendJSONStringMax(dst, server, limit+cutMargin)
	for i := range e.fields {
		room := limit - (len(dst) - start)
		if room <= 0 {
			break
		}
		f := &e.fields[i]
		dst = append(dst, ',')
		dst = enc.appendKey(dst, f.Key, room+cutMargin)
		dst = append(dst, ':')
		if enc.isSecret(f.Key) {
			dst = appendJSONString(dst, redacted)
			continue
		}
		dst = appendValue(dst, f, limit-(len(dst)-start)+cutMargin)
	}
	dst = append(dst, '}')
	if len(dst)-start > limit {
		dst = cutJSON(dst, start, limit)
	}
	return dst
}

// appendKey appends a unique key for a field.
func (enc *encoder) appendKey(dst []byte, key string, room int) []byte {
	ks := len(dst)
	reserved := isReserved(key)
	for n := 1; ; n++ {
		dst = append(dst[:ks], '"')
		if reserved {
			dst = append(dst, '_')
		}
		dst, _ = appendEscaped(dst, key, room)
		if n > 1 {
			dst = append(dst, '_')
			dst = strconv.AppendInt(dst, int64(n), 10)
		}
		dst = append(dst, '"')
		if !enc.repeated(dst, ks) {
			break
		}
	}
	enc.keys = append(enc.keys, keySpan{ks, len(dst)})
	return dst
}

// repeated reports whether the key in dst[ks:] was already written. Encoding is
// deterministic, so equal encoded keys are equal keys.
func (enc *encoder) repeated(dst []byte, ks int) bool {
	key := dst[ks:]
	for _, k := range enc.keys {
		if bytes.Equal(dst[k.start:k.end], key) {
			return true
		}
	}
	return false
}

func appendValue(dst []byte, f *Field, room int) []byte {
	switch f.kind {
	case kindString:
		return appendJSONStringMax(dst, f.str, room)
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

// isSecretKey reports whether key names a secret: after normalization, it ends with
// one of secretSuffixes or contains one of secretParts.
func isSecretKey(key string) bool {
	var buf [maxSecretKey]byte
	n := 0
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch {
		case c == '-' || c == '_' || c == '.' || c == ' ':
			continue
		case 'A' <= c && c <= 'Z':
			c += 'a' - 'A'
		}
		if n == len(buf) {
			return true
		}
		buf[n] = c
		n++
	}
	norm := buf[:n]
	for _, s := range secretSuffixes {
		if len(norm) >= len(s) && string(norm[len(norm)-len(s):]) == s {
			return true
		}
	}
	for _, s := range secretPartBytes {
		if bytes.Contains(norm, s) {
			return true
		}
	}
	return false
}

// secretPartBytes is secretParts as byte slices, so that comparing does not convert.
var secretPartBytes = func() [][]byte {
	b := make([][]byte, len(secretParts))
	for i, s := range secretParts {
		b[i] = []byte(s)
	}
	return b
}()

const hexDigits = "0123456789abcdef"

// Characters escaped beyond what JSON requires: the line and paragraph separators
// break some line-based readers.
const (
	lineSeparator      = 0x2028
	paragraphSeparator = 0x2029
)

// escapedReplacement is the JSON escape of U+FFFD, written for invalid UTF-8.
const escapedReplacement = `\` + `ufffd`

// maxEscape is the largest expansion of one input byte: \u00XX for a control character
// or an invalid byte.
const maxEscape = 6

// appendJSONString appends s as a JSON string. Invalid UTF-8 becomes U+FFFD, and U+2028
// and U+2029 are escaped, so the output is valid JSON and valid UTF-8.
func appendJSONString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	dst = appendEscapedAll(dst, s)
	return append(dst, '"')
}

// appendJSONStringMax appends s as a JSON string of at most limit bytes, quotes
// included (limit is at least 2). A longer string is cut between two characters.
func appendJSONStringMax(dst []byte, s string, limit int) []byte {
	dst = append(dst, '"')
	dst, _ = appendEscaped(dst, s, limit-2)
	return append(dst, '"')
}

// appendEscaped appends the JSON escape of s, without quotes, in at most limit bytes.
// It reports whether s was cut.
func appendEscaped(dst []byte, s string, limit int) ([]byte, bool) {
	if len(s)*maxEscape <= limit {
		return appendEscapedAll(dst, s), false
	}
	base := len(dst)
	for i := 0; i < len(s); {
		c := s[i]
		size := 1
		var unit []byte
		var esc [maxEscape]byte
		switch {
		case c >= utf8.RuneSelf:
			r, n := utf8.DecodeRuneInString(s[i:])
			size = n
			switch {
			case r == utf8.RuneError && n == 1:
				unit = append(esc[:0], escapedReplacement...)
			case r == lineSeparator || r == paragraphSeparator:
				unit = append(esc[:0], '\\', 'u', '2', '0', '2', hexDigits[r&0xf])
			}
		case c < 0x20 || c == '"' || c == '\\':
			unit = escapeASCII(esc[:0], c)
		}
		if unit == nil {
			if len(dst)-base+size > limit {
				return dst, true
			}
			dst = append(dst, s[i:i+size]...)
		} else {
			if len(dst)-base+len(unit) > limit {
				return dst, true
			}
			dst = append(dst, unit...)
		}
		i += size
	}
	return dst, false
}

// escapeASCII appends the escape of an ASCII character that JSON does not allow as is.
func escapeASCII(dst []byte, c byte) []byte {
	switch c {
	case '"', '\\':
		return append(dst, '\\', c)
	case '\n':
		return append(dst, '\\', 'n')
	case '\r':
		return append(dst, '\\', 'r')
	case '\t':
		return append(dst, '\\', 't')
	}
	return append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
}

// appendEscapedAll appends the JSON escape of s, without quotes, copying runs of
// characters that need no escape at once.
func appendEscapedAll(dst []byte, s string) []byte {
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' {
				i++
				continue
			}
			dst = append(dst, s[start:i]...)
			dst = escapeASCII(dst, c)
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
	return append(dst, s[start:]...)
}

// cutJSON cuts the JSON object in b[start:], written by encode, to at most limit bytes,
// in place, and marks it with "truncated":true. The members that fit are kept whole;
// the first one that does not fit is kept only if it is a string value that can be
// shortened, between two characters. limit must leave room for the mark: at least
// len(`{"truncated":true}`).
func cutJSON(b []byte, start, limit int) []byte {
	if len(b)-start <= limit {
		return b
	}
	// Positions are relative to b; end is the last position the kept part may reach
	// before the mark.
	end := start + limit - len(truncatedMark)
	kept := start + 1 // after the last complete member
	i := start + 1
	for i < len(b) && b[i] != '}' {
		if b[i] == ',' {
			i++
		}
		j := skipString(b, i) + 1 // after the key and the colon
		if j >= len(b) {
			break
		}
		var k int // after the value
		if b[j] == '"' {
			k = skipString(b, j)
			if k > end {
				if cut := stringCut(b, j, end-1); cut > j {
					b = append(b[:cut], '"')
					return append(b, truncatedMark...)
				}
				break
			}
		} else {
			k = j
			for k < len(b) && b[k] != ',' && b[k] != '}' {
				k++
			}
			if k > end {
				break
			}
		}
		kept, i = k, k
	}
	if kept == start+1 {
		return append(b[:start], `{"truncated":true}`...)
	}
	return append(b[:kept], truncatedMark...)
}

// skipString returns the position after the JSON string that starts at b[i].
func skipString(b []byte, i int) int {
	for j := i + 1; j < len(b); j++ {
		switch b[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}
	return len(b)
}

// stringCut returns the largest position, at most end, between two characters of the
// JSON string that starts at b[i], or i when not even the opening quote fits before
// end.
func stringCut(b []byte, i, end int) int {
	if i+1 > end {
		return i
	}
	cut := i + 1
	for j := i + 1; j < len(b) && b[j] != '"'; {
		n := 1
		switch c := b[j]; {
		case c == '\\':
			n = 2
			if j+1 < len(b) && b[j+1] == 'u' {
				n = maxEscape
			}
		case c >= 0xf0:
			n = 4
		case c >= 0xe0:
			n = 3
		case c >= 0xc0:
			n = 2
		}
		if j+n > end {
			break
		}
		j += n
		cut = j
	}
	return cut
}
