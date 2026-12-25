package dns

import (
	"strconv"
	"strings"
)

// Type is the type of a record or of a question.
type Type uint16

// Types of records: all active RFC/IANA types (D-0054), DNSSEC types, meta types, and
// obsolete types kept for wire decompression (RFC 3597, section 4) and explicit rejection.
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
	TypeNULL       Type = 10
	TypeWKS        Type = 11
	TypePTR        Type = 12
	TypeHINFO      Type = 13
	TypeMINFO      Type = 14
	TypeMX         Type = 15
	TypeTXT        Type = 16
	TypeRP         Type = 17
	TypeAFSDB      Type = 18
	TypeX25        Type = 19
	TypeISDN       Type = 20
	TypeRT         Type = 21
	TypeNSAP       Type = 22
	TypeNSAPPTR    Type = 23
	TypeSIG        Type = 24
	TypeKEY        Type = 25
	TypePX         Type = 26
	TypeGPOS       Type = 27
	TypeAAAA       Type = 28
	TypeLOC        Type = 29
	TypeNXT        Type = 30
	TypeEID        Type = 31
	TypeNIMLOC     Type = 32
	TypeSRV        Type = 33
	TypeATMA       Type = 34
	TypeNAPTR      Type = 35
	TypeKX         Type = 36
	TypeCERT       Type = 37
	TypeA6         Type = 38
	TypeDNAME      Type = 39
	TypeSINK       Type = 40
	TypeOPT        Type = 41
	TypeAPL        Type = 42
	TypeDS         Type = 43
	TypeSSHFP      Type = 44
	TypeIPSECKEY   Type = 45
	TypeRRSIG      Type = 46
	TypeNSEC       Type = 47
	TypeDNSKEY     Type = 48
	TypeDHCID      Type = 49
	TypeNSEC3      Type = 50
	TypeNSEC3PARAM Type = 51
	TypeTLSA       Type = 52
	TypeSMIMEA     Type = 53
	TypeHIP        Type = 55
	TypeCDS        Type = 59
	TypeCDNSKEY    Type = 60
	TypeOPENPGPKEY Type = 61
	TypeCSYNC      Type = 62
	TypeZONEMD     Type = 63
	TypeSVCB       Type = 64
	TypeHTTPS      Type = 65
	TypeDSYNC      Type = 66 // RFC 9859 (F16)
	TypeHHIT       Type = 67 // RFC 9886 (F16)
	TypeBRID       Type = 68 // RFC 9886 (F16)
	TypeSPF        Type = 99
	TypeUINFO      Type = 100
	TypeUID        Type = 101
	TypeGID        Type = 102
	TypeUNSPEC     Type = 103
	TypeNID        Type = 104
	TypeL32        Type = 105
	TypeL64        Type = 106
	TypeLP         Type = 107
	TypeEUI48      Type = 108
	TypeEUI64      Type = 109
	TypeNXNAME     Type = 128 // RFC 9824 meta-type in NSEC bitmaps (F16)
	TypeTKEY       Type = 249
	TypeTSIG       Type = 250
	TypeIXFR       Type = 251
	TypeAXFR       Type = 252
	TypeMAILB      Type = 253
	TypeMAILA      Type = 254
	TypeANY        Type = 255
	TypeURI        Type = 256
	TypeCAA        Type = 257
	TypeAVC        Type = 258
	TypeAMTRELAY   Type = 260
	TypeRESINFO    Type = 261
	TypeWALLET     Type = 262
	TypeTA         Type = 32768
	TypeDLV        Type = 32769
)

var typeNames = map[Type]string{
	TypeA: "A", TypeNS: "NS", TypeMD: "MD", TypeMF: "MF", TypeCNAME: "CNAME", TypeSOA: "SOA",
	TypeMB: "MB", TypeMG: "MG", TypeMR: "MR", TypeNULL: "NULL", TypeWKS: "WKS", TypePTR: "PTR",
	TypeHINFO: "HINFO", TypeMINFO: "MINFO", TypeMX: "MX", TypeTXT: "TXT", TypeRP: "RP",
	TypeAFSDB: "AFSDB", TypeX25: "X25", TypeISDN: "ISDN", TypeRT: "RT", TypeNSAP: "NSAP",
	TypeNSAPPTR: "NSAP-PTR", TypeSIG: "SIG", TypeKEY: "KEY", TypePX: "PX", TypeGPOS: "GPOS",
	TypeAAAA: "AAAA", TypeLOC: "LOC", TypeNXT: "NXT", TypeEID: "EID", TypeNIMLOC: "NIMLOC",
	TypeSRV: "SRV", TypeATMA: "ATMA", TypeNAPTR: "NAPTR", TypeKX: "KX", TypeCERT: "CERT",
	TypeA6: "A6", TypeDNAME: "DNAME", TypeSINK: "SINK", TypeOPT: "OPT", TypeAPL: "APL",
	TypeDS: "DS", TypeSSHFP: "SSHFP", TypeIPSECKEY: "IPSECKEY", TypeRRSIG: "RRSIG",
	TypeNSEC: "NSEC", TypeDNSKEY: "DNSKEY", TypeDHCID: "DHCID", TypeNSEC3: "NSEC3",
	TypeNSEC3PARAM: "NSEC3PARAM", TypeTLSA: "TLSA", TypeSMIMEA: "SMIMEA", TypeHIP: "HIP",
	TypeCDS: "CDS", TypeCDNSKEY: "CDNSKEY", TypeOPENPGPKEY: "OPENPGPKEY", TypeCSYNC: "CSYNC",
	TypeZONEMD: "ZONEMD", TypeSVCB: "SVCB", TypeHTTPS: "HTTPS",
	TypeDSYNC: "DSYNC", TypeHHIT: "HHIT", TypeBRID: "BRID", TypeSPF: "SPF",
	TypeUINFO: "UINFO", TypeUID: "UID", TypeGID: "GID", TypeUNSPEC: "UNSPEC",
	TypeNID: "NID", TypeL32: "L32", TypeL64: "L64", TypeLP: "LP", TypeEUI48: "EUI48",
	TypeEUI64: "EUI64", TypeNXNAME: "NXNAME", TypeTKEY: "TKEY", TypeTSIG: "TSIG", TypeIXFR: "IXFR", TypeAXFR: "AXFR",
	TypeMAILB: "MAILB", TypeMAILA: "MAILA", TypeANY: "ANY", TypeURI: "URI", TypeCAA: "CAA",
	TypeAVC: "AVC", TypeAMTRELAY: "AMTRELAY", TypeRESINFO: "RESINFO", TypeWALLET: "WALLET",
	TypeTA: "TA", TypeDLV: "DLV",
}

// Obsolete reports whether t was declared obsolete by RFC and is refused for editing (D-0054).
func (t Type) Obsolete() bool {
	switch t {
	case TypeMD, TypeMF, TypeMB, TypeMG, TypeMR, TypeNULL, TypeWKS, TypeX25, TypeISDN, TypeRT,
		TypeNSAP, TypeNSAPPTR, TypeSIG, TypeKEY, TypePX, TypeGPOS, TypeNXT, TypeEID, TypeNIMLOC,
		TypeATMA, TypeA6, TypeSINK, TypeSPF, TypeUINFO, TypeUID, TypeGID, TypeUNSPEC,
		TypeMAILB, TypeMAILA:
		return true
	default:
		return false
	}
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
