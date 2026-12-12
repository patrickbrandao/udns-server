package log

import (
	"encoding/binary"
	"math"
	"net/netip"
	"time"
)

type fieldKind uint8

const (
	kindNull fieldKind = iota
	kindString
	kindInt
	kindUint
	kindFloat
	kindBool
	kindDuration
	kindTime
	kindIPv4
	kindIPv6
)

// Field is a key and a value added to a record. Build it with the constructors of
// this package, such as String or Int. A Field holds no pointer besides its strings, so
// building one does not allocate.
//
// Log copies the message and the keys and texts of the fields, so a record holds no
// memory of the caller: a key or a value may be part of a larger block, such as a packet
// or a buffer that is reused, and may change once Log returns. The copy is charged to the
// queue, and keys built at run time are charged like any text (D-0053).
//
// Values of keys that name a secret are written as "[redacted]". Keys are compared word
// by word, in any case: words are separated by any character other than a letter or a
// digit, in any script, and by a change of case, and a word made of known words without a
// separator is read as those words (passhash, keypath). A key names a secret when one of
// its words is a secret word, such as password, secret, token, auth, cookie or session, or
// ends in key (api_key, tsigkey), unless it is a flag (has_password), a fact about the
// secret (key_id, key_file, token_expires) or one of a few whole names that only say
// something about it (key_path, session_timeout, but not master_key_path); session_id is
// a secret. The lists are in redact.go. Redaction goes by the key only: a secret in a field
// with an innocent key, such as value or error, is written as it is. This is a safety
// net: callers must not log secrets at all (specs/004).
//
// Keys are unique in a record: a key used by the logger itself (time, level, type, msg,
// server, truncated) gets a "_" prefix, and a repeated key gets a "_2", "_3"... suffix.
// A record has at most MaxFields fields.
type Field struct {
	Key  string
	kind fieldKind
	str  string
	num  uint64
	num2 uint64
}

// String returns a string field. Log copies the value and the key.
func String(key, value string) Field {
	return Field{Key: key, kind: kindString, str: value}
}

// Int returns an integer field.
func Int(key string, value int) Field {
	return Int64(key, int64(value))
}

// Int64 returns an integer field.
func Int64(key string, value int64) Field {
	return Field{Key: key, kind: kindInt, num: fromInt(value)}
}

// Uint64 returns an unsigned integer field.
func Uint64(key string, value uint64) Field {
	return Field{Key: key, kind: kindUint, num: value}
}

// Float64 returns a number field. NaN and infinities are written as null.
func Float64(key string, value float64) Field {
	return Field{Key: key, kind: kindFloat, num: math.Float64bits(value)}
}

// Bool returns a boolean field.
func Bool(key string, value bool) Field {
	f := Field{Key: key, kind: kindBool}
	if value {
		f.num = 1
	}
	return f
}

// Duration returns a number field with the duration in milliseconds, fractions
// included. Name the key with a "_ms" suffix, such as "duration_ms".
func Duration(key string, value time.Duration) Field {
	return Field{Key: key, kind: kindDuration, num: fromInt(int64(value))}
}

// Time returns a field with the time in UTC, in RFC 3339 format with nanoseconds.
func Time(key string, value time.Time) Field {
	return Field{Key: key, kind: kindTime, num: fromInt(value.Unix()), num2: fromInt(int64(value.Nanosecond()))}
}

// fromInt and toInt store a signed value in an unsigned field and back. The
// conversions keep the two's complement bits, so no value is lost.
func fromInt(v int64) uint64 { return uint64(v) } //nolint:gosec // bit-preserving, reversed by toInt

func toInt(v uint64) int64 { return int64(v) } //nolint:gosec // bit-preserving, reverses fromInt

// IP returns a field with the textual form of an IP address. The zero Addr is written
// as null. Log copies the zone, which is escaped like any text.
func IP(key string, addr netip.Addr) Field {
	if !addr.IsValid() {
		return Field{Key: key, kind: kindNull}
	}
	b := addr.As16()
	f := Field{
		Key:  key,
		kind: kindIPv6,
		str:  addr.Zone(),
		num:  binary.BigEndian.Uint64(b[:8]),
		num2: binary.BigEndian.Uint64(b[8:]),
	}
	if addr.Is4() {
		f.kind = kindIPv4
	}
	return f
}

// Err returns a field "error" with the error message, or null for a nil error.
func Err(err error) Field {
	return NamedErr("error", err)
}

// NamedErr returns a field with the error message, or null for a nil error. The
// message is read when the field is built, not when it is written, and Log copies it.
func NamedErr(key string, err error) Field {
	if err == nil {
		return Field{Key: key, kind: kindNull}
	}
	return String(key, err.Error())
}

// addr rebuilds the IP address of an IP field.
func (f *Field) addr() netip.Addr {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], f.num)
	binary.BigEndian.PutUint64(b[8:], f.num2)
	a := netip.AddrFrom16(b)
	if f.kind == kindIPv4 {
		return a.Unmap()
	}
	return a.WithZone(f.str)
}
