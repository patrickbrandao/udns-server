package dns

import (
	"strconv"
	"strings"
)

// Type is the type of a record or of a question.
type Type uint16

// Types of records: the ones this server handles (D-0045), the ones it makes for DNSSEC, and
// the old ones whose data has names that may come compressed (RFC 3597, section 4).
const (
	TypeA          Type = 1
	TypeNS         Type = 2
	TypeMD         Type = 3
	TypeMF         Type = 4
	TypeCNAME      Type = 5
	TypeSOA        Type = 6
	TypeMB         Type = 7
	TypeMG         Type = 8
	TypeMR         Type = 9
	TypePTR        Type = 12
	TypeHINFO      Type = 13
	TypeMINFO      Type = 14
	TypeMX         Type = 15
	TypeTXT        Type = 16
	TypeRP         Type = 17
	TypeAFSDB      Type = 18
	TypeRT         Type = 21
	TypeSIG        Type = 24
	TypePX         Type = 26
	TypeAAAA       Type = 28
	TypeNXT        Type = 30
	TypeSRV        Type = 33
	TypeNAPTR      Type = 35
	TypeDNAME      Type = 39
	TypeOPT        Type = 41
	TypeDS         Type = 43
	TypeSSHFP      Type = 44
	TypeRRSIG      Type = 46
	TypeNSEC       Type = 47
	TypeDNSKEY     Type = 48
	TypeNSEC3      Type = 50
	TypeNSEC3PARAM Type = 51
	TypeTLSA       Type = 52
	TypeSVCB       Type = 64
	TypeHTTPS      Type = 65
	TypeTSIG       Type = 250
	TypeIXFR       Type = 251
	TypeAXFR       Type = 252
	TypeANY        Type = 255
	TypeCAA        Type = 257
)

var typeNames = map[Type]string{
	TypeA: "A", TypeNS: "NS", TypeMD: "MD", TypeMF: "MF", TypeCNAME: "CNAME", TypeSOA: "SOA",
	TypeMB: "MB", TypeMG: "MG", TypeMR: "MR", TypePTR: "PTR", TypeHINFO: "HINFO",
	TypeMINFO: "MINFO", TypeMX: "MX", TypeTXT: "TXT", TypeRP: "RP", TypeAFSDB: "AFSDB",
	TypeRT: "RT", TypeSIG: "SIG", TypePX: "PX", TypeAAAA: "AAAA", TypeNXT: "NXT",
	TypeSRV: "SRV", TypeNAPTR: "NAPTR", TypeDNAME: "DNAME", TypeOPT: "OPT", TypeDS: "DS",
	TypeSSHFP: "SSHFP", TypeRRSIG: "RRSIG", TypeNSEC: "NSEC", TypeDNSKEY: "DNSKEY",
	TypeNSEC3: "NSEC3", TypeNSEC3PARAM: "NSEC3PARAM", TypeTLSA: "TLSA", TypeSVCB: "SVCB",
	TypeHTTPS: "HTTPS", TypeTSIG: "TSIG", TypeIXFR: "IXFR", TypeAXFR: "AXFR", TypeANY: "ANY",
	TypeCAA: "CAA",
}

var typeValues = invert(typeNames)

// String returns the name of the type, or TYPE and its number (RFC 3597, section 5).
func (t Type) String() string { return nameOf(typeNames, t, "TYPE") }

// ParseType reads what Type.String writes, in any case. The form with the number is accepted
// for every type.
func ParseType(s string) (Type, error) {
	if t, ok := valueOf(typeValues, s, "TYPE"); ok {
		return t, nil
	}
	return 0, ErrType
}

// Class is the class of a record or of a question.
type Class uint16

// Classes. NONE and ANY only appear in questions and in DNS UPDATE (RFC 2136).
const (
	ClassIN   Class = 1
	ClassCH   Class = 3
	ClassHS   Class = 4
	ClassNONE Class = 254
	ClassANY  Class = 255
)

var classNames = map[Class]string{
	ClassIN: "IN", ClassCH: "CH", ClassHS: "HS", ClassNONE: "NONE", ClassANY: "ANY",
}

var classValues = invert(classNames)

// String returns the name of the class, or CLASS and its number (RFC 3597, section 5).
func (c Class) String() string { return nameOf(classNames, c, "CLASS") }

// ParseClass reads what Class.String writes, in any case. The form with the number is
// accepted for every class.
func ParseClass(s string) (Class, error) {
	if c, ok := valueOf(classValues, s, "CLASS"); ok {
		return c, nil
	}
	return 0, ErrClass
}

// Opcode is the operation that a message asks for. It has 4 bits.
type Opcode uint8

// Opcodes.
const (
	OpcodeQuery  Opcode = 0
	OpcodeIQuery Opcode = 1
	OpcodeStatus Opcode = 2
	OpcodeNotify Opcode = 4
	OpcodeUpdate Opcode = 5
	OpcodeDSO    Opcode = 6
)

var opcodeNames = map[Opcode]string{
	OpcodeQuery: "QUERY", OpcodeIQuery: "IQUERY", OpcodeStatus: "STATUS",
	OpcodeNotify: "NOTIFY", OpcodeUpdate: "UPDATE", OpcodeDSO: "DSO",
}

// String returns the name of the opcode, or OPCODE and its number.
func (o Opcode) String() string { return nameOf(opcodeNames, o, "OPCODE") }

// RCode is a response code. It has 12 bits: the upper 8 only exist with EDNS (RFC 6891,
// section 6.1.3).
type RCode uint16

// Response codes of RFC 1035, RFC 2136 and RFC 6891.
const (
	RCodeNoError  RCode = 0
	RCodeFormErr  RCode = 1
	RCodeServFail RCode = 2
	RCodeNXDomain RCode = 3
	RCodeNotImp   RCode = 4
	RCodeRefused  RCode = 5
	RCodeYXDomain RCode = 6
	RCodeYXRRSet  RCode = 7
	RCodeNXRRSet  RCode = 8
	RCodeNotAuth  RCode = 9
	RCodeNotZone  RCode = 10
	RCodeBadVers  RCode = 16
)

var rcodeNames = map[RCode]string{
	RCodeNoError: "NOERROR", RCodeFormErr: "FORMERR", RCodeServFail: "SERVFAIL",
	RCodeNXDomain: "NXDOMAIN", RCodeNotImp: "NOTIMP", RCodeRefused: "REFUSED",
	RCodeYXDomain: "YXDOMAIN", RCodeYXRRSet: "YXRRSET", RCodeNXRRSet: "NXRRSET",
	RCodeNotAuth: "NOTAUTH", RCodeNotZone: "NOTZONE", RCodeBadVers: "BADVERS",
}

// String returns the name of the response code, or RCODE and its number.
func (r RCode) String() string { return nameOf(rcodeNames, r, "RCODE") }

func invert[T comparable](names map[T]string) map[string]T {
	values := make(map[string]T, len(names))
	for v, name := range names {
		values[name] = v
	}
	return values
}

func nameOf[T ~uint8 | ~uint16](names map[T]string, v T, prefix string) string {
	if name, ok := names[v]; ok {
		return name
	}
	return prefix + strconv.FormatUint(uint64(v), 10)
}

// upper maps only the ASCII letters: strings.ToUpper would turn others into them too, such as
// the long s (U+017F) into S.
func upper(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' {
			return r + 'A' - 'a'
		}
		return r
	}, s)
}

func valueOf[T ~uint16](values map[string]T, s, prefix string) (T, bool) {
	// No name is longer than this, and neither is a prefix with a 16-bit number: a longer
	// input is not worth folding.
	if len(s) > 16 {
		return 0, false
	}
	s = upper(s)
	if v, ok := values[s]; ok {
		return v, true
	}
	digits, ok := strings.CutPrefix(s, prefix)
	if !ok || digits == "" || !isDigit(digits[0]) {
		return 0, false
	}
	v, err := strconv.ParseUint(digits, 10, 16)
	return T(v), err == nil
}
