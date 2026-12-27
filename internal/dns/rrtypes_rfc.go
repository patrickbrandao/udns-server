package dns

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Additional RFC field errors (D-0054).
const (
	errCertType    = reason("must be a number from 0 to 65535, or a CERT type mnemonic")
	errEUI48       = reason("must be 6 hexadecimal bytes separated by hyphens, such as 00-00-5e-00-53-2a")
	errEUI64       = reason("must be 8 hexadecimal bytes separated by hyphens (RFC 7043)")
	errNodeID      = reason("must be 4 groups of 1 to 4 hexadecimal digits separated by colons")
	errLOC         = reason("invalid LOC coordinates or precision (RFC 1876)")
	errAPL         = reason("must be [!]afi:address/prefix, with afi 1 (IPv4) or 2 (IPv6)")
	errIPSECKEY    = reason("invalid IPSECKEY gateway or algorithm (RFC 4025)")
	errHIP         = reason("invalid HIP HIT, public key or rendezvous server (RFC 8005)")
	errAMTRELAY    = reason("invalid AMTRELAY discovery flag, type or relay (RFC 8777)")
	errZONEMD      = reason("scheme must be 1 (Simple) and hash length must match the algorithm")
	errDSYNCScheme = reason("must be a number from 0 to 255, or NOTIFY (RFC 9859)")
)

var dsyncSchemes = map[string]uint8{
	"NOTIFY": 1,
}

func appendDSYNCScheme(dst []byte, s string) ([]byte, error) {
	if len(s) <= 8 {
		if v, ok := dsyncSchemes[upper(s)]; ok {
			return append(dst, v), nil
		}
	}
	v, err := strconv.ParseUint(s, 10, 8)
	if err != nil {
		return nil, errDSYNCScheme
	}
	return append(dst, uint8(v)), nil
}

func appendDSYNCSchemeText(dst []byte, v uint8) []byte {
	if v == 1 {
		return append(dst, "NOTIFY"...)
	}
	return strconv.AppendUint(dst, uint64(v), 10)
}

var certTypes = map[string]uint16{
	"PKIX": 1, "SPKI": 2, "PGP": 3, "IPKIX": 4, "ISPKI": 5, "IPGP": 6,
	"ACPKIX": 7, "IACPKIX": 8, "URI": 253, "OID": 254,
}

func appendCertType(dst []byte, s string) ([]byte, error) {
	if len(s) <= 8 {
		if v, ok := certTypes[upper(s)]; ok {
			return binary.BigEndian.AppendUint16(dst, v), nil
		}
	}
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return nil, errCertType
	}
	return binary.BigEndian.AppendUint16(dst, uint16(v)), nil
}

func appendEUI(dst []byte, s string, n int) ([]byte, error) {
	parts := strings.Split(s, "-")
	if len(parts) != n {
		if n == 6 {
			return nil, errEUI48
		}
		return nil, errEUI64
	}
	for _, p := range parts {
		if len(p) != 2 {
			if n == 6 {
				return nil, errEUI48
			}
			return nil, errEUI64
		}
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			if n == 6 {
				return nil, errEUI48
			}
			return nil, errEUI64
		}
		dst = append(dst, byte(v))
	}
	return dst, nil
}

func appendEUIText(dst, data []byte) []byte {
	for i, b := range data {
		if i > 0 {
			dst = append(dst, '-')
		}
		dst = hex.AppendEncode(dst, []byte{b})
	}
	return dst
}

func appendNodeID(dst []byte, s string) ([]byte, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 4 {
		return nil, errNodeID
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 4 {
			return nil, errNodeID
		}
		v, err := strconv.ParseUint(p, 16, 16)
		if err != nil {
			return nil, errNodeID
		}
		dst = binary.BigEndian.AppendUint16(dst, uint16(v))
	}
	return dst, nil
}

func appendNodeIDText(dst, data []byte) []byte {
	return fmt.Appendf(dst, "%04x:%04x:%04x:%04x",
		binary.BigEndian.Uint16(data[0:2]),
		binary.BigEndian.Uint16(data[2:4]),
		binary.BigEndian.Uint16(data[4:6]),
		binary.BigEndian.Uint16(data[6:8]))
}

// --- LOC (RFC 1876) ---

const (
	locEquator  = uint32(1 << 31)
	locAltBase  = uint32(10000000)
	locMaxLat   = uint32(90 * 3600 * 1000)
	locMaxLon   = uint32(180 * 3600 * 1000)
	locDefSize  = 0x12 // 1m
	locDefHoriz = 0x16 // 10000m
	locDefVert  = 0x13 // 10m
)

func checkLOC(data []byte) error {
	if len(data) != 16 {
		return errDataShort
	}
	if data[0] != 0 {
		return errLOC
	}
	for _, b := range data[1:4] {
		mant, exp := b>>4, b&0x0f
		if mant > 9 || exp > 9 || (mant == 0 && exp != 0) {
			return errLOC
		}
	}
	lat := binary.BigEndian.Uint32(data[4:8])
	lon := binary.BigEndian.Uint32(data[8:12])
	if lat < locEquator-locMaxLat || lat > locEquator+locMaxLat {
		return errLOC
	}
	if lon < locEquator-locMaxLon || lon > locEquator+locMaxLon {
		return errLOC
	}
	return nil
}

func (p *dataParser) parseLOC(dst []byte) ([]byte, error) {
	lat, err := p.parseLOCAngle(90, "N", "S")
	if err != nil {
		return nil, err
	}
	lon, err := p.parseLOCAngle(180, "E", "W")
	if err != nil {
		return nil, err
	}
	altWord, err := p.word()
	if err != nil {
		return nil, err
	}
	alt, err := parseLOCAltitude(altWord)
	if err != nil {
		return nil, err
	}
	size, horiz, vert := byte(locDefSize), byte(locDefHoriz), byte(locDefVert)
	if w, ok, err := p.next(); err != nil {
		return nil, err
	} else if ok {
		if w.quoted {
			return nil, errQuoted
		}
		if size, err = parseLOCPrecision(w.text); err != nil {
			return nil, err
		}
		if w, ok, err = p.next(); err != nil {
			return nil, err
		} else if ok {
			if w.quoted {
				return nil, errQuoted
			}
			if horiz, err = parseLOCPrecision(w.text); err != nil {
				return nil, err
			}
			if w, ok, err = p.next(); err != nil {
				return nil, err
			} else if ok {
				if w.quoted {
					return nil, errQuoted
				}
				if vert, err = parseLOCPrecision(w.text); err != nil {
					return nil, err
				}
			}
		}
	}
	dst = append(dst, 0, size, horiz, vert)
	dst = binary.BigEndian.AppendUint32(dst, lat)
	dst = binary.BigEndian.AppendUint32(dst, lon)
	dst = binary.BigEndian.AppendUint32(dst, alt)
	return dst, nil
}

func (p *dataParser) parseLOCAngle(maxDeg uint64, pos, neg string) (uint32, error) {
	degStr, err := p.word()
	if err != nil {
		return 0, err
	}
	deg, err := strconv.ParseUint(degStr, 10, 16)
	if err != nil || deg > maxDeg {
		return 0, errLOC
	}
	var mins uint64
	var msec uint64
	hemi, err := p.word()
	if err != nil {
		return 0, err
	}
	u := upper(hemi)
	if u != pos && u != neg {
		mins, err = strconv.ParseUint(hemi, 10, 8)
		if err != nil || mins >= 60 {
			return 0, errLOC
		}
		hemi, err = p.word()
		if err != nil {
			return 0, err
		}
		u = upper(hemi)
		if u != pos && u != neg {
			msec, err = parseLOCSeconds(hemi)
			if err != nil {
				return 0, errLOC
			}
			hemi, err = p.word()
			if err != nil {
				return 0, err
			}
			u = upper(hemi)
		}
	}
	total := deg*3600000 + mins*60000 + msec
	if total > maxDeg*3600000 {
		return 0, errLOC
	}
	switch u {
	case pos:
		return locEquator + uint32(total&0xffffffff), nil
	case neg:
		return locEquator - uint32(total&0xffffffff), nil
	default:
		return 0, errLOC
	}
}

func parseLOCSeconds(s string) (uint64, error) {
	intPart, fracPart, hasDot := strings.Cut(s, ".")
	sec, err := strconv.ParseUint(intPart, 10, 8)
	if err != nil || sec >= 60 {
		return 0, errLOC
	}
	var ms uint64
	if hasDot {
		if len(fracPart) == 0 || len(fracPart) > 3 {
			return 0, errLOC
		}
		for len(fracPart) < 3 {
			fracPart += "0"
		}
		ms, err = strconv.ParseUint(fracPart, 10, 16)
		if err != nil {
			return 0, errLOC
		}
	}
	return sec*1000 + ms, nil
}

func parseLOCAltitude(s string) (uint32, error) {
	s = strings.TrimSuffix(strings.TrimSuffix(s, "m"), "M")
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	} else if strings.HasPrefix(s, "+") {
		s = s[1:]
	}
	intPart, fracPart, hasDot := strings.Cut(s, ".")
	meters, err := strconv.ParseUint(intPart, 10, 32)
	if err != nil {
		return 0, errLOC
	}
	var cm uint64
	if hasDot {
		if len(fracPart) == 0 || len(fracPart) > 2 {
			return 0, errLOC
		}
		if len(fracPart) == 1 {
			fracPart += "0"
		}
		cm, err = strconv.ParseUint(fracPart, 10, 8)
		if err != nil {
			return 0, errLOC
		}
	}
	totalCm := int64(meters)*100 + int64(cm)
	if neg {
		totalCm = -totalCm
	}
	val := int64(locAltBase) + totalCm
	if val < 0 || val > 0xffffffff {
		return 0, errLOC
	}
	return uint32(val), nil
}

func parseLOCPrecision(s string) (byte, error) {
	s = strings.TrimSuffix(strings.TrimSuffix(s, "m"), "M")
	intPart, fracPart, hasDot := strings.Cut(s, ".")
	meters, err := strconv.ParseUint(intPart, 10, 32)
	if err != nil {
		return 0, errLOC
	}
	var cm uint64
	if hasDot {
		if len(fracPart) == 0 || len(fracPart) > 2 {
			return 0, errLOC
		}
		if len(fracPart) == 1 {
			fracPart += "0"
		}
		cm, err = strconv.ParseUint(fracPart, 10, 8)
		if err != nil {
			return 0, errLOC
		}
	}
	total := meters*100 + cm
	if total > 9000000000 {
		return 0, errLOC
	}
	var exp byte
	for total >= 10 {
		total /= 10
		exp++
	}
	if exp > 9 || total > 9 {
		return 0, errLOC
	}
	return byte(total<<4) | exp, nil
}

func appendLOCText(dst, data []byte) []byte {
	lat := binary.BigEndian.Uint32(data[4:8])
	lon := binary.BigEndian.Uint32(data[8:12])
	alt := binary.BigEndian.Uint32(data[12:16])
	dst = appendLOCAngle(dst, lat, 'N', 'S')
	dst = append(dst, ' ')
	dst = appendLOCAngle(dst, lon, 'E', 'W')
	dst = append(dst, ' ')
	altCm := int64(alt) - int64(locAltBase)
	if altCm < 0 {
		dst = append(dst, '-')
		altCm = -altCm
	}
	dst = fmt.Appendf(dst, "%d.%02dm ", altCm/100, altCm%100)
	dst = appendLOCPrecText(dst, data[1])
	dst = append(dst, ' ')
	dst = appendLOCPrecText(dst, data[2])
	dst = append(dst, ' ')
	dst = appendLOCPrecText(dst, data[3])
	return dst
}

func appendLOCAngle(dst []byte, v uint32, pos, neg byte) []byte {
	hemi := pos
	var diff uint32
	if v >= locEquator {
		diff = v - locEquator
	} else {
		hemi = neg
		diff = locEquator - v
	}
	deg := diff / 3600000
	rem := diff % 3600000
	mins := rem / 60000
	rem %= 60000
	sec := rem / 1000
	ms := rem % 1000
	return fmt.Appendf(dst, "%d %d %d.%03d %c", deg, mins, sec, ms, hemi)
}

func appendLOCPrecText(dst []byte, b byte) []byte {
	mant := uint64(b >> 4)
	exp := b & 0x0f
	cm := mant
	for range exp {
		cm *= 10
	}
	return fmt.Appendf(dst, "%d.%02dm", cm/100, cm%100)
}

// --- APL (RFC 3123) ---

func checkAPL(data []byte) error {
	for len(data) > 0 {
		if len(data) < 4 {
			return errDataShort
		}
		afi := binary.BigEndian.Uint16(data[0:2])
		prefix := data[2]
		afdLen := int(data[3] & 0x7f)
		if len(data) < 4+afdLen {
			return errDataShort
		}
		switch afi {
		case 1:
			if prefix > 32 || afdLen > 4 {
				return errAPL
			}
		case 2:
			if prefix > 128 || afdLen > 16 {
				return errAPL
			}
		default:
			return errAPL
		}
		if afdLen > 0 && data[4+afdLen-1] == 0 {
			return errAPL // RFC 3123 §4: trailing zero octets MUST be omitted
		}
		data = data[4+afdLen:]
	}
	return nil
}

func (p *dataParser) parseAPL(dst []byte) ([]byte, error) {
	for {
		w, ok, err := p.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			return dst, nil
		}
		if w.quoted {
			return nil, errQuoted
		}
		s := w.text
		var neg byte
		if strings.HasPrefix(s, "!") {
			neg = 0x80
			s = s[1:]
		}
		afiStr, rest, ok := strings.Cut(s, ":")
		if !ok {
			return nil, errAPL
		}
		addrStr, prefStr, ok := strings.Cut(rest, "/")
		if !ok {
			return nil, errAPL
		}
		afi, err := strconv.ParseUint(afiStr, 10, 16)
		if err != nil || (afi != 1 && afi != 2) {
			return nil, errAPL
		}
		addr, err := netip.ParseAddr(addrStr)
		if err != nil || addr.Zone() != "" {
			return nil, errAPL
		}
		pref, err := strconv.ParseUint(prefStr, 10, 8)
		if err != nil {
			return nil, errAPL
		}
		var raw []byte
		if afi == 1 {
			if !addr.Is4() || pref > 32 {
				return nil, errAPL
			}
			a4 := addr.As4()
			raw = a4[:]
		} else {
			if !addr.Is6() || pref > 128 {
				return nil, errAPL
			}
			a16 := addr.As16()
			raw = a16[:]
		}
		for len(raw) > 0 && raw[len(raw)-1] == 0 {
			raw = raw[:len(raw)-1]
		}
		dst = binary.BigEndian.AppendUint16(dst, uint16(afi))
		dst = append(dst, byte(pref&0xff), neg|byte(len(raw)&0x7f))
		dst = append(dst, raw...)
	}
}

func appendAPLText(dst, data []byte) []byte {
	first := true
	for len(data) > 0 {
		if !first {
			dst = append(dst, ' ')
		}
		first = false
		afi := binary.BigEndian.Uint16(data[0:2])
		pref := data[2]
		neg := data[3]&0x80 != 0
		afdLen := int(data[3] & 0x7f)
		if neg {
			dst = append(dst, '!')
		}
		dst = strconv.AppendUint(dst, uint64(afi), 10)
		dst = append(dst, ':')
		if afi == 1 {
			var b [4]byte
			copy(b[:], data[4:4+afdLen])
			dst = netip.AddrFrom4(b).AppendTo(dst)
		} else {
			var b [16]byte
			copy(b[:], data[4:4+afdLen])
			dst = netip.AddrFrom16(b).AppendTo(dst)
		}
		dst = append(dst, '/')
		dst = strconv.AppendUint(dst, uint64(pref), 10)
		data = data[4+afdLen:]
	}
	return dst
}

// --- IPSECKEY (RFC 4025) ---

func checkIPSECKEY(data []byte) error {
	if len(data) < 3 {
		return errDataShort
	}
	gwType := data[1]
	rest := data[3:]
	switch gwType {
	case 0:
		// no gateway
	case 1:
		if len(rest) < 4 {
			return errDataShort
		}
		rest = rest[4:]
	case 2:
		if len(rest) < 16 {
			return errDataShort
		}
		rest = rest[16:]
	case 3:
		n, ok := plainName(rest)
		if !ok {
			return errName
		}
		rest = rest[n+1:]
	default:
		return errIPSECKEY
	}
	if (data[2] == 0 && len(rest) > 0) || (data[2] != 0 && len(rest) == 0) {
		return errIPSECKEY
	}
	return nil
}

func (p *dataParser) parseIPSECKEY(dst []byte) ([]byte, error) {
	precStr, err := p.word()
	if err != nil {
		return nil, err
	}
	prec, err := strconv.ParseUint(precStr, 10, 8)
	if err != nil {
		return nil, errUint8
	}
	gwTypeStr, err := p.word()
	if err != nil {
		return nil, err
	}
	gwType, err := strconv.ParseUint(gwTypeStr, 10, 8)
	if err != nil || gwType > 3 {
		return nil, errIPSECKEY
	}
	algStr, err := p.word()
	if err != nil {
		return nil, err
	}
	alg, err := strconv.ParseUint(algStr, 10, 8)
	if err != nil {
		return nil, errUint8
	}
	gwStr, err := p.word()
	if err != nil {
		return nil, err
	}
	dst = append(dst, byte(prec), byte(gwType), byte(alg))
	switch gwType {
	case 0:
		if gwStr != "." {
			return nil, errIPSECKEY
		}
	case 1:
		if dst, err = appendAddrBytes(dst, gwStr, kindIPv4); err != nil {
			return nil, err
		}
	case 2:
		if dst, err = appendAddrBytes(dst, gwStr, kindIPv6); err != nil {
			return nil, err
		}
	case 3:
		n, err := ParseRelativeName(gwStr, p.origin)
		if err != nil {
			return nil, err
		}
		dst = n.AppendWire(dst)
	}
	// Optional public key in base64.
	var b strings.Builder
	for {
		w, ok, err := p.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		if w.quoted {
			return nil, errQuoted
		}
		b.WriteString(w.text)
	}
	if b.Len() > 0 {
		if dst, err = base64.StdEncoding.Strict().AppendDecode(dst, []byte(b.String())); err != nil {
			return nil, errBase64
		}
	}
	return dst, nil
}

func appendIPSECKEYText(dst, data []byte) []byte {
	dst = strconv.AppendUint(dst, uint64(data[0]), 10)
	dst = append(dst, ' ')
	dst = strconv.AppendUint(dst, uint64(data[1]), 10)
	dst = append(dst, ' ')
	dst = strconv.AppendUint(dst, uint64(data[2]), 10)
	dst = append(dst, ' ')
	rest := data[3:]
	switch data[1] {
	case 0:
		dst = append(dst, '.')
	case 1:
		dst = appendAddr(dst, rest[:4])
		rest = rest[4:]
	case 2:
		dst = appendAddr(dst, rest[:16])
		rest = rest[16:]
	case 3:
		n, _ := plainName(rest)
		dst = append(dst, Name{wire: string(rest[:n])}.String()...)
		rest = rest[n+1:]
	}
	if len(rest) > 0 {
		dst = append(dst, ' ')
		dst = base64.StdEncoding.AppendEncode(dst, rest)
	}
	return dst
}

// --- HIP (RFC 8005) ---

func checkHIP(data []byte) error {
	if len(data) < 4 {
		return errDataShort
	}
	hitLen := int(data[0])
	pkLen := int(binary.BigEndian.Uint16(data[2:4]))
	if hitLen == 0 || pkLen == 0 || len(data) < 4+hitLen+pkLen {
		return errDataShort
	}
	rest := data[4+hitLen+pkLen:]
	for len(rest) > 0 {
		n, ok := plainName(rest)
		if !ok {
			return errName
		}
		rest = rest[n+1:]
	}
	return nil
}

func (p *dataParser) parseHIP(dst []byte) ([]byte, error) {
	algStr, err := p.word()
	if err != nil {
		return nil, err
	}
	alg, err := strconv.ParseUint(algStr, 10, 8)
	if err != nil {
		return nil, errUint8
	}
	hitStr, err := p.word()
	if err != nil {
		return nil, err
	}
	hit, err := hex.DecodeString(hitStr)
	if err != nil || len(hit) == 0 || len(hit) > 255 {
		return nil, errHIP
	}
	pkStr, err := p.word()
	if err != nil {
		return nil, err
	}
	pk, err := base64.StdEncoding.Strict().DecodeString(pkStr)
	if err != nil || len(pk) == 0 || len(pk) > 0xffff {
		return nil, errBase64
	}
	dst = append(dst, byte(len(hit)&0xff), byte(alg&0xff))
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(pk)&0xffff))
	dst = append(dst, hit...)
	dst = append(dst, pk...)
	for {
		w, ok, err := p.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			return dst, nil
		}
		if w.quoted {
			return nil, errQuoted
		}
		n, err := ParseRelativeName(w.text, p.origin)
		if err != nil {
			return nil, err
		}
		dst = n.AppendWire(dst)
	}
}

func appendHIPText(dst, data []byte) []byte {
	hitLen := int(data[0])
	pkLen := int(binary.BigEndian.Uint16(data[2:4]))
	dst = strconv.AppendUint(dst, uint64(data[1]), 10)
	dst = append(dst, ' ')
	dst = hex.AppendEncode(dst, data[4:4+hitLen])
	dst = append(dst, ' ')
	dst = base64.StdEncoding.AppendEncode(dst, data[4+hitLen:4+hitLen+pkLen])
	rest := data[4+hitLen+pkLen:]
	for len(rest) > 0 {
		n, _ := plainName(rest)
		dst = append(dst, ' ')
		dst = append(dst, Name{wire: string(rest[:n])}.String()...)
		rest = rest[n+1:]
	}
	return dst
}

// --- AMTRELAY (RFC 8777) ---

func checkAMTRELAY(data []byte) error {
	if len(data) < 2 {
		return errDataShort
	}
	relayType := data[1] & 0x7f
	rest := data[2:]
	switch relayType {
	case 0:
		if len(rest) != 0 {
			return errDataExtra
		}
	case 1:
		if len(rest) != 4 {
			return errAMTRELAY
		}
	case 2:
		if len(rest) != 16 {
			return errAMTRELAY
		}
	case 3:
		n, ok := plainName(rest)
		if !ok || n+1 != len(rest) {
			return errAMTRELAY
		}
	default:
		return errAMTRELAY
	}
	return nil
}

func (p *dataParser) parseAMTRELAY(dst []byte) ([]byte, error) {
	precStr, err := p.word()
	if err != nil {
		return nil, err
	}
	prec, err := strconv.ParseUint(precStr, 10, 8)
	if err != nil {
		return nil, errUint8
	}
	discStr, err := p.word()
	if err != nil {
		return nil, err
	}
	disc, err := strconv.ParseUint(discStr, 10, 8)
	if err != nil || disc > 1 {
		return nil, errAMTRELAY
	}
	rtStr, err := p.word()
	if err != nil {
		return nil, err
	}
	rt, err := strconv.ParseUint(rtStr, 10, 8)
	if err != nil || rt > 3 {
		return nil, errAMTRELAY
	}
	relayStr, err := p.word()
	if err != nil {
		return nil, err
	}
	dst = append(dst, byte(prec), byte(disc<<7)|byte(rt))
	switch rt {
	case 0:
		if relayStr != "." {
			return nil, errAMTRELAY
		}
	case 1:
		if dst, err = appendAddrBytes(dst, relayStr, kindIPv4); err != nil {
			return nil, err
		}
	case 2:
		if dst, err = appendAddrBytes(dst, relayStr, kindIPv6); err != nil {
			return nil, err
		}
	case 3:
		n, err := ParseRelativeName(relayStr, p.origin)
		if err != nil {
			return nil, err
		}
		dst = n.AppendWire(dst)
	}
	return dst, nil
}

func appendAMTRELAYText(dst, data []byte) []byte {
	dst = strconv.AppendUint(dst, uint64(data[0]), 10)
	dst = append(dst, ' ')
	dst = strconv.AppendUint(dst, uint64(data[1]>>7), 10)
	dst = append(dst, ' ')
	rt := data[1] & 0x7f
	dst = strconv.AppendUint(dst, uint64(rt), 10)
	dst = append(dst, ' ')
	rest := data[2:]
	switch rt {
	case 0:
		return append(dst, '.')
	case 1, 2:
		return appendAddr(dst, rest)
	case 3:
		return append(dst, Name{wire: string(rest[:len(rest)-1])}.String()...)
	}
	return dst
}
