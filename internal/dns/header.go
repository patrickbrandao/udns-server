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

// CheckHeader tells from the header alone whether a message that came to a server is worth
// reading, before anything that costs: Unpack, keys, zones. The header is returned for the
// answer. What to do with the message depends on the error:
//
//   - ErrHeader and ErrResponse: drop it, without an answer;
//   - an error that matches ErrFormat: answer FORMERR, with the header and no question;
//   - nil: go on, with NOTIMP for an operation that the server does not know, and Unpack for
//     the others.
//
// Only a QUERY is refused for its counts. No client sends one with answers, and the additional
// section has at most the OPT and the TSIG record. The authority section may have one record,
// the SOA of an IXFR (RFC 1995, section 3): the answer to that one is not FORMERR. So a QUERY
// that passes has at most 3 records for Unpack to read.
func CheckHeader(msg []byte) (Header, error) {
	if len(msg) < headerLen {
		return Header{}, ErrHeader
	}
	h := readHeader(msg)
	switch {
	case h.Response:
		return h, ErrResponse
	case h.Opcode == OpcodeQuery && (binary.BigEndian.Uint16(msg[6:]) > 0 ||
		binary.BigEndian.Uint16(msg[8:]) > 1 || binary.BigEndian.Uint16(msg[10:]) > 2):
		return h, errQueryCounts
	default:
		return h, nil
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
