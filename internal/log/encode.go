package log

import (
	"bytes"
	"hash/maphash"
	"math"
	"strconv"
	"strings"
	"sync/atomic"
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

// MaxFields is the largest number of fields written in a record (D-0053). The fields
// after it are left out, and the field "truncated":true is added at the end.
const MaxFields = 64

// reservedKeys are written by the logger itself. A field with one of these keys is
// written with a "_" prefix.
var reservedKeys = []string{"time", "level", "type", "msg", "server", "truncated"}

// keySpan is the position of an encoded field key in the output: the key, quotes
// included, is out[start:end], and the part before any "_2", "_3"... suffix ends at
// base. next is the next suffix to try for a key with the same base.
type keySpan struct{ start, end, base, next int }

// encoder encodes records as JSON. It keeps scratch space between records, so that
// encoding does not allocate once warmed up. It is not safe for concurrent use.
type encoder struct {
	keys []keySpan
	// line is where the dispatcher encodes a record before copying it to the record.
	line []byte
	// secret caches isSecretKey for short keys: the same few keys come again and again.
	secret map[string]bool
	// verdicts, when not nil, receives each verdict that isSecret finds, for Log.
	verdicts *keyVerdicts
	// compares counts the keys compared by appendKey; tests use it to check that the
	// work grows at most with the square of the number of fields.
	compares int
}

// Limits of the cache of isSecretKey: keys longer than maxCachedKey (128 bytes) are not
// cached, and the cache is emptied when it reaches maxCachedKeys (4096). The cache keeps
// copies of the keys, never the keys of the records, which are part of the block of texts of
// a record: it holds at most maxCachedKeys keys of maxCachedKey bytes, whatever the keys
// logged (512 KiB of keys, TestCacheOfLongestKeys).
const (
	maxCachedKey  = 128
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
	key = strings.Clone(key)
	enc.secret[key] = v
	enc.verdicts.store(key, v)
	return v
}

// verdict is what Log knows of a key: whether it names a secret, or nothing yet.
type verdict uint8

const (
	verdictUnknown verdict = iota
	verdictSecret
	verdictPublic
)

// keyVerdicts holds verdicts of isSecretKey for Log, so that Log, which decides the keys of a
// large record before it copies their values (fitTexts), does not read again the keys that
// come again and again: the dispatchers store each verdict they find for a key of at most
// maxCachedKey bytes (encoder.isSecret), and Log reads them, with no lock and no allocation.
// A key without a verdict here is decided by Log itself, with isSecretKey: the verdicts only
// save time, and a verdict found here is the one isSecretKey gives.
//
// It has 4096 slots, a power of two: 32 KiB of pointers. Each slot holds one verdict, and a
// key has two slots; a verdict may replace another, so a key may lose its verdict and get it
// again. It holds at most verdictSlots verdicts of keys of at most maxCachedKey bytes, copies
// shared with the cache of the dispatcher that found them, never the key of a record.
type keyVerdicts struct {
	seed  maphash.Seed
	slots [verdictSlots]atomic.Pointer[keyVerdict]
	// decided, when not nil, is called with each key that secret decides with isSecretKey,
	// without a verdict stored. Only tests set it, before the verdicts are in use.
	decided func(key string)
}

// keyVerdict is a verdict of isSecretKey. It does not change once stored.
type keyVerdict struct {
	key    string
	secret bool
}

// verdictSlots is the number of slots of keyVerdicts, a power of two.
const verdictSlots = 4096

func newKeyVerdicts() *keyVerdicts { return &keyVerdicts{seed: maphash.MakeSeed()} }

// slotsOf returns the two slots of key.
func (v *keyVerdicts) slotsOf(key string) (a, b *atomic.Pointer[keyVerdict]) {
	h := maphash.String(v.seed, key)
	return &v.slots[h&(verdictSlots-1)], &v.slots[h>>32&(verdictSlots-1)]
}

// store keeps the verdict of key, a copy that does not change, in one of its slots: a
// free one or one that holds key, or else the first.
func (v *keyVerdicts) store(key string, secret bool) {
	if v == nil || len(key) > maxCachedKey {
		return
	}
	a, b := v.slotsOf(key)
	slot := a
	if p := a.Load(); p != nil && p.key != key {
		if p := b.Load(); p == nil || p.key == key {
			slot = b
		}
	}
	slot.Store(&keyVerdict{key: key, secret: secret})
}

// of returns the verdict a dispatcher stored for key, or unknown. A nil *keyVerdicts knows
// nothing.
func (v *keyVerdicts) of(key string) verdict {
	if v == nil || len(key) > maxCachedKey {
		return verdictUnknown
	}
	a, b := v.slotsOf(key)
	for _, slot := range [...]*atomic.Pointer[keyVerdict]{a, b} {
		if p := slot.Load(); p != nil && p.key == key {
			if p.secret {
				return verdictSecret
			}
			return verdictPublic
		}
	}
	return verdictUnknown
}

// secret reports whether key names a secret: the verdict stored, or else isSecretKey. It
// allocates nothing. isSecretKey is not inlined, so that its scratch is on the stack only
// when there is no verdict stored.
func (v *keyVerdicts) secret(key string) bool {
	switch v.of(key) {
	case verdictSecret:
		return true
	case verdictPublic:
		return false
	}
	if v != nil && v.decided != nil {
		v.decided(key)
	}
	return isSecretKey(key)
}

// appendJSON appends the record as one JSON object, without a line break, within
// MaxRecordSize.
func appendJSON(dst []byte, e *event, server string) []byte {
	var enc encoder
	return enc.encode(dst, e, server, MaxRecordSize)
}

// encode appends the record as one JSON object of at most limit bytes, with at most
// MaxFields fields. Keys are unique: a key used by the logger gets a "_" prefix, and a
// key repeated by the fields gets a "_2", "_3"... suffix. A record cut, by size or by
// number of fields, ends with "truncated":true.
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
	// the limit; cutMembers then cuts it properly and adds the mark.
	dst = appendJSONStringMax(dst, e.msg, limit+cutMargin)
	dst = append(dst, `,"server":`...)
	dst = appendJSONStringMax(dst, server, limit+cutMargin)
	fields, truncated := e.fields, e.truncated
	if len(fields) > MaxFields {
		fields, truncated = fields[:MaxFields], true
	}
	for i := range fields {
		room := limit - (len(dst) - start)
		if room <= 0 {
			break
		}
		f := &fields[i]
		dst = append(dst, ',')
		dst = enc.appendKey(dst, f.Key, room+cutMargin)
		dst = append(dst, ':')
		if enc.isSecret(f.Key) {
			dst = appendJSONString(dst, redacted)
			continue
		}
		dst = appendValue(dst, f, limit-(len(dst)-start)+cutMargin)
	}
	if truncated && len(dst)-start+len(truncatedMark) <= limit {
		return append(dst, truncatedMark...)
	}
	dst = append(dst, '}')
	if truncated || len(dst)-start > limit {
		dst = cutMembers(dst, start, limit)
	}
	return dst
}

// appendKey appends a unique key for a field. A repeated key starts from the next
// suffix of its base, so that each key is compared with the earlier ones about once,
// and a record of n fields costs at most about n² comparisons.
func (enc *encoder) appendKey(dst []byte, key string, room int) []byte {
	ks := len(dst)
	dst = append(dst, '"')
	if isReserved(key) {
		dst = append(dst, '_')
	}
	dst, _ = appendEscaped(dst, key, room)
	base := len(dst)
	first := enc.sameBase(dst, ks, base)
	n := 1
	if first >= 0 {
		n = enc.keys[first].next
	}
	for {
		dst = dst[:base]
		if n > 1 {
			dst = append(dst, '_')
			dst = strconv.AppendInt(dst, int64(n), 10)
		}
		dst = append(dst, '"')
		if !enc.repeated(dst, ks) {
			break
		}
		n++
	}
	if first >= 0 {
		enc.keys[first].next = n + 1
	}
	enc.keys = append(enc.keys, keySpan{start: ks, end: len(dst), base: base, next: n + 1})
	return dst
}

// sameBase returns the first key written with the base dst[ks:base], or -1.
func (enc *encoder) sameBase(dst []byte, ks, base int) int {
	b := dst[ks:base]
	for i, k := range enc.keys {
		enc.compares++
		if bytes.Equal(dst[k.start:k.base], b) {
			return i
		}
	}
	return -1
}

// repeated reports whether the key in dst[ks:] was already written. Encoding is
// deterministic and gives one form to each decoded string (invalid UTF-8 and U+FFFD
// are both written as \ufffd), so equal written keys are equal keys once decoded.
func (enc *encoder) repeated(dst []byte, ks int) bool {
	key := dst[ks:]
	for _, k := range enc.keys {
		enc.compares++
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
		// The zone is escaped like any string: netip takes any text as a zone.
		dst = append(dst, '"')
		start := len(dst)
		dst = f.addr().WithZone("").AppendTo(dst)
		if f.kind == kindIPv6 && f.str != "" {
			dst = append(dst, '%')
			dst, _ = appendEscaped(dst, f.str, room-2-(len(dst)-start))
		}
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

const hexDigits = "0123456789abcdef"

// Characters escaped beyond what JSON requires: the line and paragraph separators
// break some line-based readers.
const (
	lineSeparator      = 0x2028
	paragraphSeparator = 0x2029
)

// escapedReplacement is the JSON escape of U+FFFD, written for invalid UTF-8 and for
// U+FFFD itself, so that two keys that decode to the same text are written the same.
const escapedReplacement = `\` + `ufffd`

// maxEscape is the largest expansion of one input byte: \u00XX for a control character
// or an invalid byte.
const maxEscape = 6

// appendJSONString appends s as a JSON string. Invalid UTF-8 becomes U+FFFD, and U+FFFD,
// U+2028 and U+2029 are escaped, so the output is valid JSON and valid UTF-8, and two
// strings that decode to the same text are written the same.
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
			switch r {
			case utf8.RuneError:
				unit = append(esc[:0], escapedReplacement...)
			case lineSeparator, paragraphSeparator:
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
		if r == utf8.RuneError {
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
	return cutMembers(b, start, limit)
}

// cutMembers is cutJSON for an object that must be marked: it keeps the members that
// fit in limit with the mark, even when the whole object fits without it.
func cutMembers(b []byte, start, limit int) []byte {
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
