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
	// OptionEDE is the EDNS(0) option code for Extended DNS Errors (RFC 8914, section 2).
	OptionEDE uint16 = 15
)

// Extended DNS Error (EDE) info-codes (RFC 8914, section 4).
const (
	EDEOther            uint16 = 0
	EDENotReady         uint16 = 14
	EDEBlocked          uint16 = 15
	EDEProhibited       uint16 = 18
	EDENotAuthoritative uint16 = 20
	EDENotSupported     uint16 = 21
	EDEInvalidData      uint16 = 24
)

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
