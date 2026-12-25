package dns

import (
	"encoding/base64"
	"encoding/binary"
	"slices"
	"strconv"
	"strings"
)

// Parameters of SVCB and HTTPS that have a format (RFC 9460, section 14.3.2; RFC 9848 for
// ech; RFC 9461 for dohpath; RFC 9540 for ohttp; IANA SvcParamKeys for tls-supported-groups,
// docpath, pvd, and oots, F16/D-0063). Other parameters are written as key and their number.
const (
	paramMandatory          = 0
	paramALPN               = 1
	paramNoDefaultALPN      = 2
	paramPort               = 3
	paramIPv4Hint           = 4
	paramECH                = 5
	paramIPv6Hint           = 6
	paramDOHPath            = 7
	paramOHTTP              = 8
	paramTLSSupportedGroups = 9
	paramDOCPath            = 10
	paramPVD                = 11
	paramOOTS               = 12
)

var paramNames = map[uint16]string{
	paramMandatory: "mandatory", paramALPN: "alpn", paramNoDefaultALPN: "no-default-alpn", paramPort: "port",
	paramIPv4Hint: "ipv4hint", paramECH: "ech", paramIPv6Hint: "ipv6hint",
	paramDOHPath: "dohpath", paramOHTTP: "ohttp", paramTLSSupportedGroups: "tls-supported-groups",
	paramDOCPath: "docpath", paramPVD: "pvd", paramOOTS: "oots",
}

var paramKeys = invert(paramNames)

const (
	errParamKey       = reason("unknown parameter; one without a name here is written as key and its number, such as key65280")
	errParamTwice     = reason("the parameter appears more than once")
	errParamOrder     = reason("the parameters are not in increasing order")
	errParamLong      = reason("the value is longer than 65535 bytes")
	errParamEscape    = reason("the value cannot have escapes")
	errParamEmpty     = reason("must have no value")
	errListEmpty      = reason("must be a list separated by commas, without empty items")
	errListEscape     = reason(`a backslash in a list must come before a comma or another backslash`)
	errALPN           = reason("must have protocol names from 1 to 255 bytes")
	errMandatory      = reason("must be a list of parameters")
	errMandatoryTwice = reason("a parameter is listed more than once")
	errMandatorySelf  = reason("the list cannot have mandatory itself")
	errMandatoryGone  = reason("a parameter of the list is not in the record")
	errNeedsALPN      = reason("needs the parameter alpn too")
	errECH            = reason("must be a whole list of ECH configurations (ECHConfigList), with its length")
	errAliasParams    = reason("a record with priority 0 is an alias, and an alias has no parameters")
	errParamNonEmpty  = reason("must not be empty")
	errTLSGroups      = reason("must be a non-empty list of unique 16-bit TLS group identifiers")
	errOOTS           = reason("must be an integer from 0 to 100")
)

// paramName returns how the parameter is written.
func paramName(key uint16) string {
	if name, ok := paramNames[key]; ok {
		return name
	}
	return "key" + strconv.Itoa(int(key))
}

// parseParamKey reads the name of a parameter, or key and its number without zeros at the left
// (RFC 9460, section 2.1). Names are only in lower case.
func parseParamKey(s string) (uint16, error) {
	if key, ok := paramKeys[s]; ok {
		return key, nil
	}
	digits, ok := strings.CutPrefix(s, "key")
	if !ok || len(digits) > 1 && digits[0] == '0' {
		return 0, errParamKey
	}
	key, err := strconv.ParseUint(digits, 10, 16)
	if err != nil {
		return 0, errParamKey
	}
	return uint16(key), nil
}

// params reads the rest of the text as parameters, in any order, and appends them in the one
// of the message. What checkParams checks is left for it.
func (p *dataParser) params(dst []byte) ([]byte, error) {
	type param struct {
		key   uint16
		value []byte
	}
	var params []param
	for count := 1; ; count++ {
		name, value, ok, err := p.param()
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		key, err := parseParamKey(name)
		if err != nil {
			return nil, &DataError{Field: "parameter " + strconv.Itoa(count), Err: err}
		}
		data, err := parseParamValue(key, value.text, name == paramNames[key])
		if err == nil && len(data) > MaxMessageLen {
			err = errParamLong
		}
		if err != nil {
			return nil, &DataError{Field: paramName(key), Err: err}
		}
		params = append(params, param{key, data})
	}
	slices.SortFunc(params, func(a, b param) int { return int(a.key) - int(b.key) })
	for i, v := range params {
		if i > 0 && params[i-1].key == v.key {
			return nil, &DataError{Field: paramName(v.key), Err: errParamTwice}
		}
		if len(dst) > MaxMessageLen { // dataParser.field is told at the end
			break
		}
		dst = binary.BigEndian.AppendUint16(dst, v.key)
		dst = binary.BigEndian.AppendUint16(dst, uint16(len(v.value)&0xffff))
		dst = append(dst, v.value...)
	}
	return dst, nil
}

// parseParamValue reads the value of a parameter. One that is written with its number, and not
// with its name, has its bytes as they are in the message.
func parseParamValue(key uint16, text string, named bool) ([]byte, error) {
	if named && key != paramALPN && key != paramDOHPath && key != paramDOCPath && strings.Contains(text, `\`) {
		return nil, errParamEscape // RFC 9460, sections 7.2, 7.3 and 8; RFC 9848, section 3
	}
	if !named || key == paramNoDefaultALPN || key == paramOHTTP || key == paramPVD {
		return appendDecoded(nil, text)
	}
	if key == paramDOHPath || key == paramDOCPath {
		return appendDecoded(nil, text)
	}
	if key == paramPort {
		return appendUint16Text(nil, text)
	}
	if key == paramOOTS {
		v, err := strconv.ParseUint(text, 10, 8)
		if err != nil || v > 100 {
			return nil, errOOTS
		}
		return []byte{uint8(v)}, nil
	}
	if key == paramECH {
		value, err := base64.StdEncoding.Strict().DecodeString(text)
		if err != nil {
			return nil, errBase64
		}
		return value, nil
	}
	if key == paramALPN {
		value, err := appendDecoded(nil, text)
		if err != nil {
			return nil, err
		}
		return parseALPN(value)
	}
	var data []byte
	var keys []uint16
	for item := range strings.SplitSeq(text, ",") {
		if item == "" {
			return nil, errListEmpty
		}
		var err error
		switch key {
		case paramIPv4Hint:
			data, err = appendAddrBytes(data, item, kindIPv4)
		case paramIPv6Hint:
			data, err = appendAddrBytes(data, item, kindIPv6)
		case paramTLSSupportedGroups:
			data, err = appendUint16Text(data, item)
		default: // paramMandatory
			var k uint16
			k, err = parseParamKey(item)
			keys = append(keys, k)
		}
		if err != nil {
			return nil, err
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		data = binary.BigEndian.AppendUint16(data, k)
	}
	return data, nil
}

// parseALPN reads a list of protocols, in which a comma and a backslash are after a backslash
// (RFC 9460, appendix A.1).
func parseALPN(value []byte) ([]byte, error) {
	data := make([]byte, 1, len(value)+1)
	start := 0 // of the current protocol: its length byte
	for i := 0; ; i++ {
		if i == len(value) || value[i] == ',' {
			switch n := len(data) - start - 1; {
			case n == 0:
				return nil, errListEmpty
			case n > 255:
				return nil, errALPN
			default:
				data[start] = uint8(n & 0xff)
			}
			if i == len(value) {
				return data, nil
			}
			start = len(data)
			data = append(data, 0)
			continue
		}
		if value[i] == '\\' {
			if i++; i == len(value) || value[i] != '\\' && value[i] != ',' {
				return nil, errListEscape
			}
		}
		data = append(data, value[i])
	}
}

// nextParam returns the first parameter in data and what comes after it, or false when data
// ends before it does.
func nextParam(data []byte) (key uint16, value, rest []byte, ok bool) {
	if len(data) < 4 {
		return 0, nil, nil, false
	}
	end := 4 + int(binary.BigEndian.Uint16(data[2:]))
	if end > len(data) {
		return 0, nil, nil, false
	}
	return binary.BigEndian.Uint16(data), data[4:end], data[end:], true
}

// checkParams checks the parameters one by one, and their order (RFC 9460, section 2.2).
func checkParams(data []byte) error {
	last := -1
	for len(data) > 0 {
		key, value, rest, ok := nextParam(data)
		if !ok {
			return errDataShort
		}
		err := checkParamValue(key, value)
		switch {
		case int(key) == last:
			err = errParamTwice
		case int(key) < last:
			err = errParamOrder
		}
		if err != nil {
			return &DataError{Field: paramName(key), Err: err}
		}
		last, data = int(key), rest
	}
	return nil
}

func checkParamValue(key uint16, value []byte) error {
	switch key {
	case paramMandatory:
		if len(value) == 0 || len(value)%2 != 0 {
			return errMandatory
		}
		last := -1
		for ; len(value) > 0; value = value[2:] {
			switch k := int(binary.BigEndian.Uint16(value)); {
			case k == paramMandatory:
				return errMandatorySelf
			case k == last:
				return errMandatoryTwice
			case k < last:
				return errParamOrder
			default:
				last = k
			}
		}
	case paramALPN:
		if len(value) == 0 {
			return errALPN
		}
		for len(value) > 0 {
			size := 1 + int(value[0])
			if size == 1 || size > len(value) {
				return errALPN
			}
			value = value[size:]
		}
	case paramNoDefaultALPN, paramOHTTP, paramPVD:
		if len(value) != 0 {
			return errParamEmpty
		}
	case paramPort:
		if len(value) != 2 {
			return errUint16
		}
	case paramIPv4Hint:
		if len(value) == 0 || len(value)%4 != 0 {
			return errIPv4
		}
	case paramECH:
		return checkECH(value)
	case paramIPv6Hint:
		if len(value) == 0 || len(value)%16 != 0 {
			return errIPv6
		}
	case paramDOHPath, paramDOCPath:
		if len(value) == 0 {
			return errParamNonEmpty
		}
	case paramTLSSupportedGroups:
		if len(value) == 0 || len(value)%2 != 0 {
			return errTLSGroups
		}
		seen := make(map[uint16]struct{}, len(value)/2)
		for i := 0; i < len(value); i += 2 {
			g := binary.BigEndian.Uint16(value[i:])
			if _, dup := seen[g]; dup {
				return errTLSGroups
			}
			seen[g] = struct{}{}
		}
	case paramOOTS:
		if len(value) != 1 || value[0] > 100 {
			return errOOTS
		}
	}
	return nil
}

// checkECH checks the lengths in an ECHConfigList (RFC 9849, section 4): the one of the list,
// which is part of the value (RFC 9848, section 3), and the one of each configuration. So a value
// that was cut, or that has a configuration without its list, is refused. The contents of a
// configuration are not looked into: they depend on its version, a client skips the versions
// that it does not know, and nothing here tells whether the servers have the key.
func checkECH(value []byte) error {
	if len(value) < 6 || int(binary.BigEndian.Uint16(value)) != len(value)-2 {
		return errECH
	}
	for list := value[2:]; len(list) > 0; {
		// A configuration has the layout of a parameter: two bytes, its length and the rest.
		_, _, rest, ok := nextParam(list)
		if !ok {
			return errECH
		}
		list = rest
	}
	return nil
}

// checkParamsTogether checks that the parameters of a record in ServiceMode, already checked
// one by one, have what each other needs (RFC 9460, sections 2.4.3, 7.1.1 and 8). One in
// AliasMode has none.
func checkParamsTogether(data []byte) error {
	var mandatory []byte // the part of the list that was not found yet; both are in order
	hasALPN := false
	for len(data) > 0 {
		key, value, rest, ok := nextParam(data)
		if !ok {
			break
		}
		data = rest
		switch key {
		case paramMandatory:
			mandatory = value
			continue
		case paramALPN:
			hasALPN = true
		case paramNoDefaultALPN:
			if !hasALPN {
				return &DataError{Field: paramName(key), Err: errNeedsALPN}
			}
		}
		if len(mandatory) > 1 && binary.BigEndian.Uint16(mandatory) == key {
			mandatory = mandatory[2:]
		}
	}
	if len(mandatory) > 0 {
		return &DataError{Field: paramName(paramMandatory), Err: errMandatoryGone}
	}
	return nil
}

// appendParamsText writes parameters that checkParams accepted.
func appendParamsText(dst, data []byte) []byte {
	for first := true; len(data) > 0; first = false {
		key, value, rest, ok := nextParam(data)
		if !ok {
			break
		}
		data = rest
		if !first {
			dst = append(dst, ' ')
		}
		dst = append(dst, paramName(key)...)
		if len(value) == 0 {
			continue
		}
		dst = append(dst, '=')
		var size int // of each item of a list
		switch key {
		case paramPort:
			dst = strconv.AppendUint(dst, uint64(binary.BigEndian.Uint16(value)), 10)
			continue
		case paramOOTS:
			dst = strconv.AppendUint(dst, uint64(value[0]), 10)
			continue
		case paramALPN:
			dst = appendQuoted(dst, alpnList(value))
			continue
		case paramECH:
			dst = base64.StdEncoding.AppendEncode(append(dst, '"'), value)
			dst = append(dst, '"')
			continue
		case paramMandatory, paramTLSSupportedGroups:
			size = 2
		case paramIPv4Hint:
			size = 4
		case paramIPv6Hint:
			size = 16
		default:
			dst = appendQuoted(dst, value)
			continue
		}
		for i := 0; i < len(value); i += size {
			if i > 0 {
				dst = append(dst, ',')
			}
			item := value[i : i+size]
			switch key {
			case paramMandatory:
				dst = append(dst, paramName(binary.BigEndian.Uint16(item))...)
			case paramTLSSupportedGroups:
				dst = strconv.AppendUint(dst, uint64(binary.BigEndian.Uint16(item)), 10)
			default:
				dst = appendAddr(dst, item)
			}
		}
	}
	return dst
}

// alpnList returns the list that parseALPN reads.
func alpnList(value []byte) []byte {
	var list []byte
	for i := 0; i < len(value); i += 1 + int(value[i]) {
		if i > 0 {
			list = append(list, ',')
		}
		for _, c := range value[i+1:][:value[i]] {
			if c == ',' || c == '\\' {
				list = append(list, '\\')
			}
			list = append(list, c)
		}
	}
	return list
}
