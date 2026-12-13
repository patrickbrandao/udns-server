package dns

import "encoding/binary"

const (
	// headerLen is the length of the header, and the first offset where a name can be.
	headerLen = 12
	// MaxMessageLen is the largest length of a message: the length prefix of TCP has
	// 16 bits.
	MaxMessageLen = 65535
	// maxTTL is the largest TTL (RFC 2181, section 8).
	maxTTL = 1<<31 - 1
)

// Header is the header of a message, without the record counts (RFC 1035, section 4.1.1; AD
// and CD, RFC 4035). The reserved bit is ignored when reading and written as zero.
type Header struct {
	ID                 uint16
	Response           bool // QR
	Opcode             Opcode
	Authoritative      bool // AA
	Truncated          bool // TC
	RecursionDesired   bool // RD
	RecursionAvailable bool // RA
	AuthenticData      bool // AD
	CheckingDisabled   bool // CD
	// RCode is the whole response code, with the upper bits that the OPT record carries.
	RCode RCode
}

// Bits of the second field of the header.
const (
	bitQR = 1 << 15
	bitAA = 1 << 10
	bitTC = 1 << 9
	bitRD = 1 << 8
	bitRA = 1 << 7
	bitAD = 1 << 5
	bitCD = 1 << 4
)

// readHeader reads the header from msg, which has at least headerLen bytes.
func readHeader(msg []byte) Header {
	bits := binary.BigEndian.Uint16(msg[2:])
	return Header{
		ID:                 binary.BigEndian.Uint16(msg),
		Response:           bits&bitQR != 0,
		Opcode:             Opcode(msg[2] >> 3 & 0xf),
		Authoritative:      bits&bitAA != 0,
		Truncated:          bits&bitTC != 0,
		RecursionDesired:   bits&bitRD != 0,
		RecursionAvailable: bits&bitRA != 0,
		AuthenticData:      bits&bitAD != 0,
		CheckingDisabled:   bits&bitCD != 0,
		RCode:              RCode(bits & 0xf),
	}
}

// put writes the header, with the lower bits of the response code, at the start of msg. It
// leaves the counts alone.
func (h *Header) put(msg []byte) {
	bits := uint16(h.Opcode&0xf)<<11 | uint16(h.RCode&0xf)
	for _, flag := range [...]struct {
		set bool
		bit uint16
	}{
		{h.Response, bitQR}, {h.Authoritative, bitAA}, {h.Truncated, bitTC},
		{h.RecursionDesired, bitRD}, {h.RecursionAvailable, bitRA},
		{h.AuthenticData, bitAD}, {h.CheckingDisabled, bitCD},
	} {
		if flag.set {
			bits |= flag.bit
		}
	}
	binary.BigEndian.PutUint16(msg, h.ID)
	binary.BigEndian.PutUint16(msg[2:], bits)
}
