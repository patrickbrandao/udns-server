package main

import (
	"bytes"
	"encoding/binary"
)

// rawMessage is a message that is not an ordinary question: the rows of the table of specs/005
// that are not about the data of a zone.
type rawMessage struct {
	label string
	want  int // response code of ours by specs/005, or dropped
	bytes []byte
}

// dropped is for a message that has no answer.
const dropped = -1

// longMessage begins the label of those longer than the server takes over UDP, and only there.
const longMessage = "over-1232-bytes"

// header returns the header of a message, with the numbers of records of each section.
func header(flags uint16, counts ...uint16) []byte {
	b := binary.BigEndian.AppendUint16([]byte{0, 0}, flags)
	for i := range 4 {
		n := uint16(0)
		if i < len(counts) {
			n = counts[i]
		}
		b = binary.BigEndian.AppendUint16(b, n)
	}
	return b
}

// opt returns an OPT record. Its TTL has the rest of the response code, the version and the flags.
func opt(size uint16, ttl uint32, options ...byte) []byte {
	b := binary.BigEndian.AppendUint16([]byte{0, 0, typeOPT}, size)
	b = binary.BigEndian.AppendUint32(b, ttl)
	b = binary.BigEndian.AppendUint16(b, uint16(len(options)&0xffff))
	return append(b, options...)
}

// rawMessages returns the messages, without an identifier.
func rawMessages() []rawMessage {
	const opcode = 1 << 11
	asked := func(name string, typ, class uint16) []byte {
		wire, err := packName(name)
		if err != nil {
			panic(err) // only the names below come here
		}
		b := binary.BigEndian.AppendUint16(wire, typ)
		return binary.BigEndian.AppendUint16(b, class)
	}
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	www := asked("www.example.", typeA, classIN)
	many := asked("many.example.", typeA, classIN)
	apex := asked("example.", typeSOA, classIN)
	// www.example. A 192.0.2.80, with a pointer to the question.
	address := []byte{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 80}
	// example. SOA . . 1 0 0 0 0, as a client of IXFR says which version it has.
	soa := join([]byte{0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 0, 0, 22, 0, 0, 0, 0, 0, 1}, make([]byte, 16))
	long := join(www, opt(1232, 0, append([]byte{0, 12, 5, 0}, make([]byte, 1280)...)...))
	// The name of the last record goes through n pointers: it leads to the last of the ones in the
	// option before it, each of which leads to the one before, up to the question.
	chained := func(n int) []byte {
		b := join(header(0, 1, 0, 0, 2), www)
		to := headerLen
		var pointers []byte
		for i := range n - 1 {
			pointers = binary.BigEndian.AppendUint16(pointers, uint16((0xc000|to)&0xffff))
			to = len(b) + 11 + 4 + 2*i
		}
		option := binary.BigEndian.AppendUint16([]byte{0xfd, 0xe9}, uint16(len(pointers)&0xffff))
		b = append(b, opt(1232, 0, append(option, pointers...)...)...)
		return append(binary.BigEndian.AppendUint16(b, uint16((0xc000|to)&0xffff)), address[2:]...)
	}
	label63 := append([]byte{63}, bytes.Repeat([]byte{'x'}, 63)...)

	return []rawMessage{
		{"plain", 0, join(header(0, 1), www)}, // what follows differs from this one in one thing

		// Operations that are not supported.
		{"opcode-iquery", 4, join(header(1*opcode, 1), www)},
		{"opcode-status", 4, join(header(2*opcode, 1), www)},
		{"opcode-3", 4, join(header(3*opcode, 1), www)},
		{"notify", 4, join(header(4*opcode|flagAA, 1), apex)},
		{"notify-not-hosted", 4, join(header(4*opcode|flagAA, 1), asked("elsewhere.invalid.", typeSOA, classIN))},
		{"update", 5, join(header(5*opcode, 1), apex)},
		{"opcode-15", 4, join(header(15*opcode, 1), www)},
		{"opcode-15-edns", 4, join(header(15*opcode, 1, 0, 0, 1), www, opt(1232, 0))},
		// What an operation that is not known has after the header does not matter.
		{"opcode-15-5-records", 4, join(header(15*opcode|flagRD, 1, 5), www, bytes.Repeat(address, 5))},
		{"opcode-15-5-records-missing", 4, join(header(15*opcode|flagRD, 1, 5), www)},
		{"opcode-15-cut", 4, join(header(15*opcode|flagRD, 1), www[:len(www)-3])},

		// Transfers of zones.
		{"axfr", 5, join(header(0, 1), asked("example.", typeAXFR, classIN))},
		{"ixfr", 5, join(header(0, 1, 0, 1), asked("example.", typeIXFR, classIN), soa)},
		{"axfr-not-hosted", 5, join(header(0, 1), asked("elsewhere.invalid.", typeAXFR, classIN))},

		// EDNS(0).
		{"edns-version-1", 16, join(header(0, 1, 0, 0, 1), www, opt(1232, 1<<16))},
		{"edns-version-255-do", 16, join(header(flagRD, 1, 0, 0, 1), www, opt(1232, 255<<16|0x8000))},
		{"edns-size-0", 0, join(header(0, 1, 0, 0, 1), many, opt(0, 0))},
		{"edns-size-1", 0, join(header(0, 1, 0, 0, 1), asked("fit-edns-512.example.", typeTXT, classIN), opt(1, 0))},
		{"edns-size-1-over", 0, join(header(0, 1, 0, 0, 1), asked("over-edns-512.example.", typeTXT, classIN), opt(1, 0))},
		{"edns-size-511", 0, join(header(0, 1, 0, 0, 1), asked("fit-edns-512.example.", typeTXT, classIN), opt(511, 0))},
		{"edns-size-511-over", 0, join(header(0, 1, 0, 0, 1), asked("over-edns-512.example.", typeTXT, classIN), opt(511, 0))},
		{"edns-size-65535", 0, join(header(0, 1, 0, 0, 1), many, opt(65535, 0))},
		{"edns-flags", 0, join(header(0, 1, 0, 0, 1), www, opt(1232, 0x7fff))},
		{"edns-unknown-option", 0, join(header(0, 1, 0, 0, 1), www, opt(1232, 0, 0xfd, 0xe9, 0, 2, 1, 2))},
		{"edns-option-cut", 1, join(header(0, 1, 0, 0, 1), www, opt(1232, 0, 0xfd, 0xe9, 0, 9, 1, 2))},
		{"edns-twice", 1, join(header(0, 1, 0, 0, 2), www, opt(1232, 0), opt(1232, 0))},
		{"edns-with-a-name", 1, join(header(0, 1, 0, 0, 1), www, []byte{0xc0, 12}, opt(1232, 0)[1:])},
		{"edns-in-the-answer", 1, join(header(0, 1, 1), www, opt(1232, 0))},

		// Classes other than IN.
		{"class-ch", 5, join(header(0, 1), asked("version.bind.", typeTXT, classCH))},
		{"class-hs", 5, join(header(0, 1), asked("www.example.", typeA, 4))},
		{"class-any", 5, join(header(0, 1), asked("www.example.", typeA, 255))},

		// Types that are not of records of a zone.
		{"type-0", 0, join(header(0, 1), asked("www.example.", 0, classIN))},
		{"type-opt", 0, join(header(0, 1), asked("www.example.", typeOPT, classIN))},
		{"type-tkey", 0, join(header(0, 1), asked("www.example.", 249, classIN))},
		{"type-tsig", 0, join(header(0, 1), asked("www.example.", 250, classIN))},
		{"type-maila", 0, join(header(0, 1), asked("www.example.", 254, classIN))},
		{"type-mailb", 0, join(header(0, 1), asked("www.example.", 253, classIN))},

		// Flags that mean nothing in a query, or that an authoritative server does not act on.
		{"flag-aa", 0, join(header(flagAA, 1), www)},
		{"flag-tc", 0, join(header(flagTC, 1), www)},
		{"flag-ra", 0, join(header(flagRA, 1), www)},
		{"flag-z", 0, join(header(flagZ, 1), www)},
		{"flag-ad", 0, join(header(flagAD, 1), www)},
		{"flag-cd", 0, join(header(flagCD, 1), www)},
		{"rcode-in-the-query", 0, join(header(3, 1), www)},

		// Messages that are not well formed.
		{"answer", dropped, join(header(flagQR, 1), www)},
		{"short-header", dropped, header(0, 1)[:11]},
		{"no-question", 1, header(0)},
		{"no-question-edns", 1, join(header(0, 0, 0, 0, 1), opt(1232, 0))},
		{"two-questions", 1, join(header(0, 2), www, many)},
		{"no-question-rd", 1, header(flagRD)},
		{"question-missing", 1, header(0, 1)},
		{"question-cut", 1, join(header(0, 1), www[:len(www)-3])},
		{"question-cut-rd", 1, join(header(flagRD, 1), www[:len(www)-3])},
		{"bytes-after", 1, join(header(0, 1), www, []byte{0})},
		{"record-missing", 1, join(header(0, 1, 0, 0, 1), www)},
		{"record-in-answer", 1, join(header(0, 1, 1), www, address)},
		{"record-in-answer-rd", 1, join(header(flagRD, 1, 1), www, address)},
		{"record-in-authority", 0, join(header(0, 1, 0, 1), www, address)},
		{"record-in-additional", 0, join(header(0, 1, 0, 0, 1), www, address)},
		{"pointer-to-itself", 1, join(header(0, 1), []byte{0xc0, 12, 0, 1, 0, 1})},
		{"pointer-forward", 1, join(header(0, 1), []byte{0xc0, 14, 0, 0, 1, 0, 1})},
		{"label-type-01", 1, join(header(0, 1), []byte{0x41, 'x', 0, 0, 1, 0, 1})},
		{"name-too-long", 1, join(header(0, 1), label63, label63, label63, label63, []byte{0, 0, 1, 0, 1})},
		{"pointers-127", 0, chained(127)},
		{"pointers-128", 1, chained(128)},
		{longMessage, 1, join(header(0, 1, 0, 0, 1), long)},
		{longMessage + "-rd", 1, join(header(flagRD, 1, 0, 0, 1), long)},
	}
}
