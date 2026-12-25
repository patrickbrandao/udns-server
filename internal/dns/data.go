package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
)

// maxDataText is the largest length of the text of the data of one record. It is more than any
// data needs, however it is escaped. The longest texts are the one of NSEC and NSEC3 with every
// type, as TYPE65535 and a space for each bit, after at most 8 KB of the other fields; and the
// one of a list of protocols in SVCB, with 8 characters for each byte, escaped twice.
const maxDataText = max(len("TYPE65535 ")<<16, 8*MaxMessageLen) + 8<<10

// DataError says what is wrong with the data of a record: in which field, and why. It never
// repeats the input, and its text is for the user of the API.
type DataError struct {
	Type Type
	// Field is the name that the RFC of the type gives to the field, in lower case, or the
	// name of a parameter of SVCB. It is empty when the error is not of one field.
	Field string
	// Err is the reason. For a name, it is one of the errors of ParseName.
	Err error
}

func (e *DataError) Error() string {
	if e.Field == "" {
		return e.Type.String() + ": " + e.Err.Error()
	}
	return e.Type.String() + " " + e.Field + ": " + e.Err.Error()
}

// Unwrap returns the reason.
func (e *DataError) Unwrap() error { return e.Err }

// reason is why a field is wrong.
type reason string

func (r reason) Error() string { return string(r) }

const (
	errMissing    = reason("missing")
	errExtra      = reason("there is text after the last field")
	errTextLong   = reason("the text is too long")
	errDataLong   = reason("the data is longer than 65535 bytes")
	errDataShort  = reason("the data ends before the end of the field")
	errDataExtra  = reason("there are bytes after the last field")
	errDataLayout = reason("the data does not fit the type")
	errNoText     = reason(`this type has no text form here; write the data as \#, its length in bytes and the bytes in hexadecimal`)

	errComment    = reason(`a semicolon starts a comment, which is not accepted here; put the value in quotes, or write \;`)
	errParens     = reason("a parenthesis has no pair")
	errLines      = reason("there is more than one line; a record only goes over several lines inside parentheses")
	errQuotePlace = reason("a quote is out of place; a value in quotes is separated by spaces from what is around it")
	errQuoteOpen  = reason("a quote is not closed")
	errQuoted     = reason("this field is written without quotes")
	errControl    = reason(`there is a control character or a line break in a value; write it as \DDD, in decimal`)
	errEscape     = reason(`invalid escape; use \DDD, from \000 to \255, or \ and a printable character`)

	errUint8     = reason("must be a number from 0 to 255")
	errUint16    = reason("must be a number from 0 to 65535")
	errUint32    = reason("must be a number from 0 to 4294967295")
	errAlgorithm = reason("must be a number from 0 to 255, or the name of a DNSSEC algorithm")
	errTime      = reason("must be a date and time in UTC, as YYYYMMDDHHmmSS, from 1970 to 2106, or a number of seconds since 1970")
	errIPv4      = reason("must be an IPv4 address, such as 192.0.2.1")
	errIPv6      = reason("must be an IPv6 address, such as 2001:db8::1")
	errName      = reason("the data has no valid name without compression")
	errString    = reason("a string is longer than 255 bytes; split it into several strings, each in quotes")
	errTag       = reason("must have only ASCII letters and digits, from 1 to 255")
	errHex       = reason("must be bytes in hexadecimal, with two digits for each byte")
	errBase64    = reason("must be bytes in Base64")
	errSalt      = reason("must be from 1 to 255 bytes in hexadecimal, without spaces, or a hyphen for none")
	errHash      = reason("must be from 1 to 255 bytes in Base32 with the extended hexadecimal alphabet, without padding")
	errBitmap    = reason("the bit maps of types are malformed")
	errMetaType  = reason("the type is not of records that a zone has")

	errCAAFlags   = reason("must be 0, or 128 for a critical property")
	errProtocol   = reason("must be 3")
	errHashLength = reason("the length is not the one of the hash algorithm")
)

// field is one field of the data of a record.
type field struct {
	name string
	kind fieldKind
}

// dataFormats has the fields of each type that has a text form here, in order. What the
// fields alone do not tell is in checkFields.
var dataFormats = map[Type][]field{
	TypeA:     {{"address", kindIPv4}},                                        // RFC 1035, section 3.4.1
	TypeAAAA:  {{"address", kindIPv6}},                                        // RFC 3596, section 2.2
	TypeNS:    {{"name server", kindName}},                                    // RFC 1035, section 3.3.11
	TypeCNAME: {{"target", kindName}},                                         // RFC 1035, section 3.3.1
	TypePTR:   {{"target", kindName}},                                         // RFC 1035, section 3.3.12
	TypeMX:    {{"preference", kindUint16}, {"exchange", kindName}},           // RFC 1035, section 3.3.9
	TypeTXT:   {{"text", kindStrings}},                                        // RFC 1035, section 3.3.14
	TypeCAA:   {{"flags", kindUint8}, {"tag", kindTag}, {"value", kindValue}}, // RFC 8659, section 4.1
	TypeSOA: { // RFC 1035, section 3.3.13
		{"mname", kindName}, {"rname", kindName}, {"serial", kindUint32}, {"refresh", kindUint32},
		{"retry", kindUint32}, {"expire", kindUint32}, {"minimum", kindUint32},
	},
	TypeSRV: { // RFC 2782
		{"priority", kindUint16}, {"weight", kindUint16}, {"port", kindUint16}, {"target", kindName},
	},
	TypeTLSA: { // RFC 6698, section 2
		{"certificate usage", kindUint8}, {"selector", kindUint8}, {"matching type", kindUint8},
		{"certificate association data", kindHex},
	},
	TypeSSHFP: { // RFC 4255, section 3
		{"algorithm", kindUint8}, {"fingerprint type", kindUint8}, {"fingerprint", kindHex},
	},
	TypeSVCB:  {{"priority", kindUint16}, {"target", kindName}, {"parameters", kindParams}}, // RFC 9460, section 2
	TypeHTTPS: {{"priority", kindUint16}, {"target", kindName}, {"parameters", kindParams}}, // RFC 9460, section 9
	TypeDSYNC: { // RFC 9859, section 2
		{"rrtype", kindType}, {"scheme", kindDSYNCScheme}, {"port", kindUint16}, {"target", kindName},
	},
	TypeHHIT: {{"data", kindBase64}}, // RFC 9886
	TypeBRID: {{"data", kindBase64}}, // RFC 9886
	TypeDS: { // RFC 4034, section 5
		{"key tag", kindUint16}, {"algorithm", kindAlgorithm}, {"digest type", kindUint8}, {"digest", kindHex},
	},
	TypeDNSKEY: { // RFC 4034, section 2
		{"flags", kindUint16}, {"protocol", kindUint8}, {"algorithm", kindAlgorithm}, {"public key", kindBase64},
	},
	TypeRRSIG: { // RFC 4034, section 3
		{"type covered", kindType}, {"algorithm", kindAlgorithm}, {"labels", kindUint8},
		{"original TTL", kindUint32}, {"signature expiration", kindTime}, {"signature inception", kindTime},
		{"key tag", kindUint16}, {"signer's name", kindName}, {"signature", kindBase64},
	},
	TypeNSEC: {{"next domain name", kindName}, {"types", kindTypes}}, // RFC 4034, section 4
	TypeNSEC3: { // RFC 5155, section 3
		{"hash algorithm", kindUint8}, {"flags", kindUint8}, {"iterations", kindUint16}, {"salt", kindSalt},
		{"next hashed owner name", kindHash}, {"types", kindTypes},
	},
	TypeNSEC3PARAM: { // RFC 5155, section 4
		{"hash algorithm", kindUint8}, {"flags", kindUint8}, {"iterations", kindUint16}, {"salt", kindSalt},
	},
	// Additional active RFC types (D-0054).
	TypeHINFO: {{"cpu", kindString}, {"os", kindString}},           // RFC 1035 / 8482
	TypeMINFO: {{"rmailbx", kindName}, {"emailbx", kindName}},      // RFC 1035
	TypeRP:    {{"mbox-dname", kindName}, {"txt-dname", kindName}}, // RFC 1183
	TypeAFSDB: {{"subtype", kindUint16}, {"hostname", kindName}},   // RFC 1183
	TypeLOC:   {{"location", kindLOC}},                             // RFC 1876
	TypeNAPTR: { // RFC 2915 / 3403
		{"order", kindUint16}, {"preference", kindUint16}, {"flags", kindString},
		{"services", kindString}, {"regexp", kindString}, {"replacement", kindName},
	},
	TypeKX: {{"preference", kindUint16}, {"exchanger", kindName}}, // RFC 2230
	TypeCERT: { // RFC 4398
		{"type", kindCertType}, {"key tag", kindUint16}, {"algorithm", kindAlgorithm}, {"certificate", kindBase64},
	},
	TypeDNAME:    {{"target", kindName}},       // RFC 6672
	TypeAPL:      {{"items", kindAPL}},         // RFC 3123
	TypeIPSECKEY: {{"ipseckey", kindIPSECKEY}}, // RFC 4025
	TypeDHCID:    {{"digest", kindBase64}},     // RFC 4701
	TypeSMIMEA: { // RFC 8162
		{"certificate usage", kindUint8}, {"selector", kindUint8}, {"matching type", kindUint8},
		{"certificate association data", kindHex},
	},
	TypeHIP: {{"hip", kindHIP}}, // RFC 8005
	TypeCDS: { // RFC 7344
		{"key tag", kindUint16}, {"algorithm", kindAlgorithm}, {"digest type", kindUint8}, {"digest", kindHex},
	},
	TypeCDNSKEY: { // RFC 7344
		{"flags", kindUint16}, {"protocol", kindUint8}, {"algorithm", kindAlgorithm}, {"public key", kindBase64},
	},
	TypeOPENPGPKEY: {{"public key", kindBase64}},                                              // RFC 7929
	TypeCSYNC:      {{"soa serial", kindUint32}, {"flags", kindUint16}, {"types", kindTypes}}, // RFC 7477
	TypeZONEMD: { // RFC 8976
		{"serial", kindUint32}, {"scheme", kindUint8}, {"hash algorithm", kindUint8}, {"digest", kindHex},
	},
	TypeNID:      {{"preference", kindUint16}, {"nodeid", kindNodeID}},                              // RFC 6742
	TypeL32:      {{"preference", kindUint16}, {"locator32", kindIPv4}},                             // RFC 6742
	TypeL64:      {{"preference", kindUint16}, {"locator64", kindNodeID}},                           // RFC 6742
	TypeLP:       {{"preference", kindUint16}, {"fqdn", kindName}},                                  // RFC 6742
	TypeEUI48:    {{"address", kindEUI48}},                                                          // RFC 7043
	TypeEUI64:    {{"address", kindEUI64}},                                                          // RFC 7043
	TypeURI:      {{"priority", kindUint16}, {"weight", kindUint16}, {"target", kindNonEmptyValue}}, // RFC 7553
	TypeAVC:      {{"text", kindStrings}},                                                           // IANA AVC
	TypeAMTRELAY: {{"relay", kindAMTRELAY}},                                                         // RFC 8777
	TypeRESINFO:  {{"text", kindStrings}},                                                           // RFC 9606
	TypeWALLET:   {{"text", kindStrings}},                                                           // IANA WALLET
	TypeTA: { // DNSSEC Trust Authorities
		{"key tag", kindUint16}, {"algorithm", kindAlgorithm}, {"digest type", kindUint8}, {"digest", kindHex},
	},
	TypeDLV: { // RFC 4431
		{"key tag", kindUint16}, {"algorithm", kindAlgorithm}, {"digest type", kindUint8}, {"digest", kindHex},
	},
}

// Editable reports whether users can create records of type t (D-0054). All active RFC types
// and generic RFC 3597 TYPEnnn are editable; meta types, reserved types, RFC-obsoleted types,
// and server-generated DNSSEC records are refused.
func (t Type) Editable() bool {
	if isMeta(t) || t == 65535 || t.Obsolete() {
		return false
	}
	switch t {
	case TypeRRSIG, TypeNSEC, TypeDNSKEY, TypeNSEC3, TypeNSEC3PARAM:
		return false
	default:
		return true
	}
}

// isMeta reports whether t is never the type of a record of a zone: 0, OPT, and the ones from
// 128 to 255, kept for questions and for what only exists in messages (RFC 6895, section 3.1).
func isMeta(t Type) bool { return t == 0 || t == TypeOPT || t >= 128 && t <= 255 }

// ParseData reads the data of a record of type t in the text form of its RFC, such as
// "10 mail" for MX, and returns it as in Record.Data, checked as in ValidateData. Any type,
// known or not, may be in the generic form that AppendUnknownData writes; a type without a
// text form here only in that one.
//
// As in a zone file, a name without a dot at the end is relative to origin, and a single @ is
// origin (RFC 1035, section 5.1). When origin is the root, every name is complete.
//
// Every error is a *DataError.
func ParseData(t Type, s string, origin Name) ([]byte, error) {
	if len(s) > maxDataText {
		return nil, newDataError(t, "", errTextLong)
	}
	p := dataParser{scanner{s: s}, origin}
	first := p.scanner
	w, ok, err := first.next()
	if err == nil && ok && !w.quoted && w.text == `\#` {
		return p.generic(t)
	}
	fields, known := dataFormats[t]
	if !known {
		if err == nil {
			err = errNoText
		}
		return nil, newDataError(t, "", err)
	}
	var data []byte
	for _, f := range fields {
		if data, err = p.field(data, f.kind); err != nil {
			return nil, newDataError(t, f.name, err)
		}
		if len(data) > MaxMessageLen {
			return nil, newDataError(t, f.name, errDataLong)
		}
	}
	if err := p.end(); err != nil {
		return nil, newDataError(t, "", err)
	}
	if err := ValidateData(t, data); err != nil {
		return nil, err
	}
	return data, nil
}

// generic reads the generic form of RFC 3597, section 5. What it stands for has to be valid
// for a known type.
func (p *dataParser) generic(t Type) ([]byte, error) {
	var b strings.Builder
	for {
		w, ok, err := p.next()
		if err != nil {
			return nil, newDataError(t, "", err)
		}
		if !ok {
			break
		}
		if w.quoted {
			return nil, newDataError(t, "", ErrUnknownData)
		}
		b.WriteString(w.text)
		b.WriteByte(' ')
	}
	data, err := ParseUnknownData(b.String())
	if err != nil {
		return nil, newDataError(t, "", err)
	}
	if err := ValidateData(t, data); err != nil {
		return nil, err
	}
	return data, nil
}

// AppendData appends to dst the data of a record of type t in the text form that ParseData
// reads, with complete names. Data that has no text form, because the type has none here or
// because ValidateData refuses it, comes out in the generic form of AppendUnknownData.
func AppendData(dst []byte, t Type, data []byte) []byte {
	// A copy, because what was checked is read again: the one who calls may be reusing data.
	data = bytes.Clone(data)
	var parts dataParts
	fields, known := dataFormats[t]
	if !known || len(data) > MaxMessageLen || splitData(t, data, fields, &parts) != nil {
		return AppendUnknownData(dst, data)
	}
	for i, f := range fields {
		if i > 0 {
			dst = append(dst, ' ')
		}
		before := len(dst)
		dst = f.kind.appendText(dst, parts[i])
		if i > 0 && len(dst) == before { // a list without items, at the end
			dst = dst[:before-1]
		}
	}
	return dst
}

// ValidateData checks the data of a record of type t, as it is in Record.Data: the fields,
// their values, and that nothing is missing or left over. The data of a type that the server
// does not know is always valid.
//
// It is stricter than Message.Unpack, which only looks at what it needs to read a message:
// data from the network that is going to be stored has to pass here. Every error is a
// *DataError.
func ValidateData(t Type, data []byte) error {
	if len(data) > MaxMessageLen {
		return newDataError(t, "", errDataLong)
	}
	fields, known := dataFormats[t]
	if !known {
		if l, ok := layoutOf(t); ok {
			if _, _, ok = l.plainFits(data); !ok {
				return newDataError(t, "", errDataLayout)
			}
		}
		return nil
	}
	var parts dataParts
	return splitData(t, data, fields, &parts)
}

// maxFields is the largest number of fields of a type.
const maxFields = 9

// dataParts has the bytes of each field of some data.
type dataParts [maxFields][]byte

// splitData checks data, of a type that has the given fields, and finds each of them.
func splitData(t Type, data []byte, fields []field, parts *dataParts) error {
	for i, f := range fields {
		size, err := f.kind.size(data)
		if err != nil {
			return newDataError(t, f.name, err)
		}
		parts[i], data = data[:size], data[size:]
	}
	if len(data) > 0 {
		return newDataError(t, "", errDataExtra)
	}
	if i, err := checkFields(t, parts); err != nil {
		return newDataError(t, fields[i].name, err)
	}
	return nil
}

// checkFields checks what the fields of a type, each already checked, do not tell one by one.
// It returns which field is wrong.
func checkFields(t Type, parts *dataParts) (field int, err error) {
	switch t {
	case TypeCAA: // the other flags must be zero
		if parts[0][0]&0x7f != 0 {
			return 0, errCAAFlags
		}
	case TypeDNSKEY, TypeCDNSKEY:
		if parts[1][0] != 3 {
			return 1, errProtocol
		}
	case TypeDS, TypeCDS, TypeTA, TypeDLV: // SHA-1, SHA-256 (RFC 4509) and SHA-384 (RFC 6605)
		return 3, checkHash(parts[2][0], len(parts[3]), 0, 20, 32, 0, 48)
	case TypeSSHFP: // SHA-1 and SHA-256 (RFC 6594)
		return 2, checkHash(parts[1][0], len(parts[2]), 0, 20, 32)
	case TypeTLSA, TypeSMIMEA: // the whole content, SHA-256 and SHA-512
		return 3, checkHash(parts[2][0], len(parts[3]), 0, 32, 64)
	case TypeZONEMD: // RFC 8976: scheme 1 (Simple), SHA-384 (48) or SHA-512 (64)
		if parts[1][0] != 1 {
			return 1, errZONEMD
		}
		return 3, checkHash(parts[2][0], len(parts[3]), 0, 48, 64)
	case TypeNSEC3: // SHA-1; the first byte of the hash is its length
		return 4, checkHash(parts[0][0], len(parts[4])-1, 0, 20)
	case TypeNSEC: // the NSEC itself is there
		if len(parts[1]) == 0 {
			return 1, errMissing
		}
	case TypeSVCB, TypeHTTPS:
		if binary.BigEndian.Uint16(parts[0]) != 0 {
			return 2, checkParamsTogether(parts[2])
		}
		// Who receives an alias ignores its parameters (RFC 9460, section 2.4.2): one that has
		// them does not do what was meant.
		if len(parts[2]) > 0 {
			return 2, errAliasParams
		}
	}
	return 0, nil
}

// checkHash checks the length of a hash made with the given algorithm. The lengths are by the
// number of the algorithm, zero when it is not known.
func checkHash(algorithm byte, length int, lengths ...int) error {
	if int(algorithm) < len(lengths) && lengths[algorithm] != 0 && length != lengths[algorithm] {
		return errHashLength
	}
	return nil
}

// newDataError completes an error with the type, and with the field when it has none yet.
func newDataError(t Type, field string, err error) error {
	var e *DataError
	if errors.As(err, &e) {
		return &DataError{Type: t, Field: e.Field, Err: e.Err}
	}
	return &DataError{Type: t, Field: field, Err: err}
}
