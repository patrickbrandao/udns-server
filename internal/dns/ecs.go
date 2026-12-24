package dns

import (
	"encoding/binary"
	"net/netip"
)

const (
	// OptionECS is the EDNS(0) option code for EDNS Client Subnet (RFC 7871, section 6).
	OptionECS uint16 = 8

	// Address family numbers defined by IANA for ECS (RFC 7871, section 6).
	ECSFamIPv4 uint16 = 1
	ECSFamIPv6 uint16 = 2

	// Privacy truncation ceilings enforced by udns-server (D-0060, specs/017).
	ECSMaxIPv4Prefix uint8 = 24
	ECSMaxIPv6Prefix uint8 = 56

	// MaxECSOptionLen is the maximum encoded length of an EDNS(0) ECS option including its 4-byte EDNS header:
	// 4 (opt header) + 4 (family+source+scope) + 16 (IPv6 address) = 24 bytes.
	MaxECSOptionLen = optionHeaderLen + 4 + 16
)

// ECS represents an EDNS Client Subnet option (RFC 7871, section 6).
type ECS struct {
	Family       uint16
	SourcePrefix uint8
	ScopePrefix  uint8
	Addr         netip.Addr
}

// ParseECS parses the wire payload (after option code and length) of an EDNS(0) ECS option.
// It returns ErrFormat if the option is malformed under RFC 7871 §6 (unknown family, out-of-range
// prefix length, or incoherent address byte length). Zero heap allocations.
func ParseECS(data []byte) (ECS, error) {
	if len(data) < 4 {
		return ECS{}, ErrFormat
	}
	family := binary.BigEndian.Uint16(data[0:2])
	srcLen := data[2]
	scopeLen := data[3]
	var maxBits uint8
	switch family {
	case ECSFamIPv4:
		maxBits = 32
	case ECSFamIPv6:
		maxBits = 128
	default:
		return ECS{}, ErrFormat
	}
	if srcLen > maxBits || scopeLen > maxBits {
		return ECS{}, ErrFormat
	}
	needBytes := (int(srcLen) + 7) / 8
	addrBytes := data[4:]
	if len(addrBytes) != needBytes {
		return ECS{}, ErrFormat
	}
	var addr netip.Addr
	if family == ECSFamIPv4 {
		var a4 [4]byte
		copy(a4[:], addrBytes)
		maskTrailingBits(a4[:], srcLen)
		addr = netip.AddrFrom4(a4)
	} else {
		var a6 [16]byte
		copy(a6[:], addrBytes)
		maskTrailingBits(a6[:], srcLen)
		addr = netip.AddrFrom16(a6)
	}
	return ECS{
		Family:       family,
		SourcePrefix: srcLen,
		ScopePrefix:  scopeLen,
		Addr:         addr,
	}, nil
}

// maskTrailingBits clears host bits beyond prefixLen in addr.
func maskTrailingBits(addr []byte, prefixLen uint8) {
	fullBytes := int(prefixLen) / 8
	remBits := int(prefixLen) % 8
	if remBits > 0 && fullBytes < len(addr) {
		addr[fullBytes] &= ^byte((1 << (8 - remBits)) - 1)
		fullBytes++
	}
	for i := fullBytes; i < len(addr); i++ {
		addr[i] = 0
	}
}

// Truncated returns the privacy-truncated client prefix capped at /24 for IPv4 and /56 for IPv6
// (D-0060, specs/017), together with the effective prefix length. Zero heap allocations.
func (e ECS) Truncated() (prefix netip.Prefix, effectiveLen uint8) {
	switch e.Family {
	case ECSFamIPv4:
		effectiveLen = min(e.SourcePrefix, ECSMaxIPv4Prefix)
	case ECSFamIPv6:
		effectiveLen = min(e.SourcePrefix, ECSMaxIPv6Prefix)
	}
	if !e.Addr.IsValid() {
		return netip.Prefix{}, 0
	}
	return netip.PrefixFrom(e.Addr, int(effectiveLen)).Masked(), effectiveLen
}

// AppendWire appends the complete EDNS(0) ECS option (option code 8 + length + payload) to dst
// without heap allocations when dst has at least MaxECSOptionLen spare capacity.
func (e ECS) AppendWire(dst []byte) []byte {
	var maxBits uint8
	switch e.Family {
	case ECSFamIPv4:
		maxBits = 32
	case ECSFamIPv6:
		maxBits = 128
	default:
		return dst
	}
	srcLen := min(e.SourcePrefix, maxBits)
	scopeLen := min(e.ScopePrefix, maxBits)
	needBytes := (int(srcLen) + 7) / 8
	optLen := 4 + needBytes

	dst = binary.BigEndian.AppendUint16(dst, OptionECS)
	dst = binary.BigEndian.AppendUint16(dst, uint16(optLen&0xffff))
	dst = binary.BigEndian.AppendUint16(dst, e.Family)
	dst = append(dst, srcLen, scopeLen)
	if needBytes == 0 {
		return dst
	}
	if e.Family == ECSFamIPv4 {
		a4 := e.Addr.As4()
		maskTrailingBits(a4[:], srcLen)
		return append(dst, a4[:needBytes]...)
	}
	a6 := e.Addr.As16()
	maskTrailingBits(a6[:], srcLen)
	return append(dst, a6[:needBytes]...)
}

// AppendECS appends an EDNS Client Subnet option (RFC 7871, code 8) to o.
func (o Options) AppendECS(e ECS) (Options, error) {
	if e.Family != ECSFamIPv4 && e.Family != ECSFamIPv6 {
		return o, ErrOptions
	}
	var buf [MaxECSOptionLen]byte
	encoded := e.AppendWire(buf[:0])
	return o.Append(OptionECS, encoded[optionHeaderLen:])
}

// FirstECS extracts and validates the first EDNS Client Subnet option (code 8) in o.
// Returns (ecs, true, nil) when present and valid, (zero, false, nil) when absent,
// or (zero, true, ErrFormat) when malformed (calling code must reply FORMERR).
// Performs zero heap allocations.
func (o Options) FirstECS() (ecs ECS, found bool, err error) {
	rem := o
	for len(rem) > 0 {
		size := rem.first()
		if size == 0 {
			return ECS{}, false, nil
		}
		if binary.BigEndian.Uint16(rem[0:2]) == OptionECS {
			parsed, perr := ParseECS(rem[optionHeaderLen:size])
			if perr != nil {
				return ECS{}, true, perr
			}
			return parsed, true, nil
		}
		rem = rem[size:]
	}
	return ECS{}, false, nil
}
