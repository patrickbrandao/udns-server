package dns

import (
	"encoding/binary"
	"iter"
)

const (
	// MinUDPSize is the size of UDP message that every client takes (RFC 1035, section
	// 4.2.1; RFC 6891, section 6.2.3).
	MinUDPSize = 512
	// optFixedLen is the length of an OPT record without its options: the root name, type,
	// class, TTL and length of the data.
	optFixedLen = 11
	// optionHeaderLen is the length of the code and of the length of an EDNS option.
	optionHeaderLen = 4
	// bitDO is the DNSSEC OK flag, in the TTL of the OPT record.
	bitDO = 1 << 15
	// OptionExpire is the EDNS(0) option code for Secondary Zone Expire (RFC 7314, F15).
	OptionExpire uint16 = 9
	// OptionPadding is the EDNS(0) option code for Padding (RFC 7830 / RFC 8467, F16).
	OptionPadding uint16 = 12
	// PaddingBlockSize is the recommended response padding block size in bytes over encrypted
	// transports (RFC 8467, section 4.1; specs/005, specs/018, F16).
	PaddingBlockSize = 468
	// OptionEDE is the EDNS(0) option code for Extended DNS Errors (RFC 8914, section 2).
	OptionEDE uint16 = 15
	// OptionReportChannel is the EDNS(0) option code for DNS Error Reporting (RFC 9567, F16).
	OptionReportChannel uint16 = 18
	// OptionZoneVersion is the EDNS(0) option code for Zone Version (RFC 9660, F16).
	OptionZoneVersion uint16 = 19
	// ZoneVersionTypeSOASerial is the RFC 9660 §4 type code for SOA-SERIAL (0).
	ZoneVersionTypeSOASerial uint8 = 0
)

// Extended DNS Error (EDE) info-codes (RFC 8914, section 4).
const (
	EDEOther            uint16 = 0
	EDENotReady         uint16 = 14
	EDEBlocked          uint16 = 15
	EDEProhibited       uint16 = 18
	EDEExpired          uint16 = 19
	EDENotAuthoritative uint16 = 20
	EDENotSupported     uint16 = 21
	EDENetworkError     uint16 = 23
	EDEInvalidData      uint16 = 24
)

// ParseExpire parses an EDNS EXPIRE option payload (RFC 7314 §2):
// empty (0 bytes) in a client request, or a 4-byte uint32 in seconds in a server reply.
func ParseExpire(data []byte) (seconds uint32, hasValue bool, err error) {
	switch len(data) {
	case 0:
		return 0, false, nil
	case 4:
		return binary.BigEndian.Uint32(data), true, nil
	default:
		return 0, false, ErrFormat
	}
}

// FirstExpire returns the first EDNS EXPIRE option (code 9) in o without heap allocations.
func (o Options) FirstExpire() (seconds uint32, hasValue, found bool, err error) {
	for code, data := range o.All() {
		if code == OptionExpire {
			sec, hv, perr := ParseExpire(data)
			if perr != nil {
				return 0, false, true, perr
			}
			return sec, hv, true, nil
		}
	}
	return 0, false, false, nil
}

// AppendExpireWire appends an EDNS EXPIRE option (code 9) to dst.
// When hasValue is false, appends the 0-length request form (4 bytes total);
// when hasValue is true, appends the 4-byte uint32 response form (8 bytes total).
func AppendExpireWire(dst []byte, hasValue bool, seconds uint32) []byte {
	dst = binary.BigEndian.AppendUint16(dst, OptionExpire)
	if !hasValue {
		return binary.BigEndian.AppendUint16(dst, 0)
	}
	dst = binary.BigEndian.AppendUint16(dst, 4)
	return binary.BigEndian.AppendUint32(dst, seconds)
}

// AppendEDE appends an Extended DNS Error option (RFC 8914, code 15) to o.
func (o Options) AppendEDE(code uint16, extraText string) (Options, error) {
	data := make([]byte, 2+len(extraText))
	binary.BigEndian.PutUint16(data[:2], code)
	copy(data[2:], extraText)
	return o.Append(OptionEDE, data)
}

// FirstEDE returns the first EDE info-code and extra text in o, or ok=false if none is present.
func (o Options) FirstEDE() (code uint16, extraText string, ok bool) {
	for optCode, data := range o.All() {
		if optCode == OptionEDE && len(data) >= 2 {
			return binary.BigEndian.Uint16(data[:2]), string(data[2:]), true
		}
	}
	return 0, "", false
}

// HasPadding reports whether o contains an EDNS(0) PADDING option (RFC 7830, code 12).
func (o Options) HasPadding() bool {
	for optCode := range o.All() {
		if optCode == OptionPadding {
			return true
		}
	}
	return false
}

// FirstPaddingLen returns the payload length of the first EDNS(0) PADDING option, if present.
func (o Options) FirstPaddingLen() (int, bool) {
	for optCode, data := range o.All() {
		if optCode == OptionPadding {
			return len(data), true
		}
	}
	return 0, false
}

// HasReportChannelRequest reports whether o contains a valid RFC 9567 §4.2 client Report-Channel
// request (option code 18 with OPTION-LENGTH == 0). Non-empty option 18 in a query is ignored
// per RFC 9567 §4.2.
func (o Options) HasReportChannelRequest() bool {
	for optCode, data := range o.All() {
		if optCode == OptionReportChannel && len(data) == 0 {
			return true
		}
	}
	return false
}

// FirstReportChannel parses the first RFC 9567 Report-Channel option (code 18) carrying an
// uncompressed non-root agent domain name.
func (o Options) FirstReportChannel() (agent Name, found bool, err error) {
	for optCode, data := range o.All() {
		if optCode == OptionReportChannel {
			if len(data) == 0 {
				return Name{}, true, nil
			}
			n, ok := plainName(data)
			if !ok || n+1 != len(data) {
				return Name{}, true, ErrFormat
			}
			return Name{wire: string(data[:n])}, true, nil
		}
	}
	return Name{}, false, nil
}

// AppendReportChannelWire appends an RFC 9567 Report-Channel EDNS(0) option (code 18)
// carrying the uncompressed wire encoding of agent to dst. Root/empty agent is a no-op.
func AppendReportChannelWire(dst []byte, agent Name) []byte {
	if agent.IsRoot() {
		return dst
	}
	wireLen := agent.Len()
	dst = binary.BigEndian.AppendUint16(dst, OptionReportChannel)
	dst = binary.BigEndian.AppendUint16(dst, uint16(wireLen&0xffff))
	return agent.AppendWire(dst)
}

// FirstZoneVersionRequest checks whether o contains an EDNS(0) ZONEVERSION option (RFC 9660,
// code 19). In a client query, OPTION-LENGTH must be 0 (RFC 9660 §3.2); a non-empty option 19
// returns (true, ErrFormat) so the server responds with FORMERR.
func (o Options) FirstZoneVersionRequest() (found bool, err error) {
	for optCode, data := range o.All() {
		if optCode == OptionZoneVersion {
			if len(data) != 0 {
				return true, ErrFormat
			}
			return true, nil
		}
	}
	return false, nil
}

// FirstZoneVersion parses the first ZONEVERSION response option (RFC 9660 §2.1).
// For Type == ZoneVersionTypeSOASerial (0), version has length 4 (big-endian uint32 SOA serial).
func (o Options) FirstZoneVersion() (labelCount uint8, versionType uint8, version []byte, found bool, err error) {
	for optCode, data := range o.All() {
		if optCode == OptionZoneVersion {
			if len(data) < 2 {
				return 0, 0, nil, true, ErrFormat
			}
			lc, vt, ver := data[0], data[1], data[2:]
			if vt == ZoneVersionTypeSOASerial && len(ver) != 4 {
				return 0, 0, nil, true, ErrFormat
			}
			return lc, vt, ver, true, nil
		}
	}
	return 0, 0, nil, false, nil
}

// AppendZoneVersionSOASerialWire appends an RFC 9660 ZONEVERSION option (code 19) with
// TYPE=0 (SOA-SERIAL) to dst (10 bytes total: 4-byte option header + 1-byte label count +
// 1-byte type + 4-byte big-endian SOA serial).
func AppendZoneVersionSOASerialWire(dst []byte, labelCount uint8, serial uint32) []byte {
	dst = binary.BigEndian.AppendUint16(dst, OptionZoneVersion)
	dst = binary.BigEndian.AppendUint16(dst, 6)
	dst = append(dst, labelCount, ZoneVersionTypeSOASerial)
	return binary.BigEndian.AppendUint32(dst, serial)
}

// EDNS is the content of an OPT record (RFC 6891, section 6.1). The upper bits of the
// response code are in Header.RCode. Flags other than DO are ignored when reading and
// written as zero.
type EDNS struct {
	// UDPSize is the size of UDP message that the sender takes, as it came. Use MaxUDP.
	UDPSize uint16
	// Version is the EDNS version. The only one defined is 0.
	Version uint8
	// DO is the DNSSEC OK flag (RFC 3225).
	DO bool
	// Options has the options, known or not. It is always empty when a message with a
	// version other than 0 is read: the format of its options is not known.
	Options Options
}

// MaxUDP returns the size of UDP message that the sender takes: values below 512 count as
// 512 (RFC 6891, section 6.2.3).
func (e EDNS) MaxUDP() int { return max(int(e.UDPSize), MinUDPSize) }

// Options is a list of EDNS options, in the format of the message (RFC 6891, section
// 6.1.2).
type Options []byte

// Append adds an option to the end of the list. It returns ErrOptions, and the same list,
// when the options would not fit an OPT record.
func (o Options) Append(code uint16, data []byte) (Options, error) {
	if len(data) > MaxMessageLen || len(o)+optionHeaderLen+len(data) > MaxMessageLen {
		return o, ErrOptions
	}
	o = binary.BigEndian.AppendUint16(o, code)
	o = binary.BigEndian.AppendUint16(o, uint16(len(data)&0xffff))
	return append(o, data...), nil
}

// All goes through the options, in order. The data is part of o: copy it to keep it.
func (o Options) All() iter.Seq2[uint16, []byte] {
	return func(yield func(uint16, []byte) bool) {
		for len(o) > 0 {
			size := o.first()
			if size == 0 || !yield(binary.BigEndian.Uint16(o), o[optionHeaderLen:size:size]) {
				return
			}
			o = o[size:]
		}
	}
}

// first returns the length of the first option with its header, or zero when it is cut.
func (o Options) first() int {
	if len(o) < optionHeaderLen {
		return 0
	}
	size := optionHeaderLen + int(binary.BigEndian.Uint16(o[2:]))
	if size > len(o) {
		return 0
	}
	return size
}

func (o Options) valid() bool {
	for len(o) > 0 {
		size := o.first()
		if size == 0 {
			return false
		}
		o = o[size:]
	}
	return true
}
