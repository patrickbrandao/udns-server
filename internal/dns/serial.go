package dns

// SerialCompare compares two 32-bit DNS SOA serial numbers using RFC 1982 serial number
// arithmetic. It returns -1 if a < b, +1 if a > b, and 0 if a == b (or distance == 2^31).
func SerialCompare(a, b uint32) int {
	if a == b {
		return 0
	}
	diff := a - b
	const half = uint32(1) << 31
	if diff == half {
		return 0
	}
	if diff < half {
		return 1
	}
	return -1
}

// SerialGreater reports whether serial a is strictly greater than b under RFC 1982.
func SerialGreater(a, b uint32) bool {
	return SerialCompare(a, b) > 0
}

// NextMonotonicSerial returns max(unixSec, prev+1) in RFC 1982 mod 2^32 arithmetic
// (specs/007, specs/019, D-0062). Multiple edits within the same second always advance
// the serial by at least +1, and if the clock jumped backward the serial never decreases.
func NextMonotonicSerial(prev uint32, unixSec int64) uint32 {
	candidate := uint32(max(unixSec, 0) & 0xffffffff)
	if prev == 0 {
		if candidate == 0 {
			return 1
		}
		return candidate
	}
	next := prev + 1
	if SerialGreater(candidate, next) {
		return candidate
	}
	return next
}
