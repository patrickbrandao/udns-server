package dns

import (
	"errors"
	"strings"
)

var (
	ErrAutoPTRZone   = errors.New("auto-PTR requires a reverse zone under in-addr.arpa or ip6.arpa")
	ErrAutoPTRSuffix = errors.New("auto-PTR suffix must be a valid DNS domain name")
	ErrAutoPTRConfig = errors.New("auto-PTR prefix or separator produces an invalid DNS name")
)

const (
	inAddrArpaWire = "\x07in-addr\x04arpa"
	ip6ArpaWire    = "\x03ip6\x04arpa"
)

var (
	inAddrArpaName = Name{wire: inAddrArpaWire}
	ip6ArpaName    = Name{wire: ip6ArpaWire}
)

// AutoPTR is a pre-compiled dynamic PTR synthesizer for unsigned reverse zones (F11, D-0057).
type AutoPTR struct {
	Zone      Name
	Prefix    string
	Suffix    string
	Separator string
	TTL       uint32
	isV6      bool

	// Pre-compiled wire segments used by Synthesize on the DNS query hot path.
	prefixWire []byte // complete wire labels in Prefix before its last dot
	prefixTail string // partial label bytes in Prefix after its last dot
	sepHasDot  bool   // whether Separator splits labels
	sepHead    string // bytes before the first dot in Separator (when sepHasDot)
	sepMidWire []byte // complete wire labels strictly between first and last dot in Separator
	sepTail    string // Separator when !sepHasDot, or bytes after the last dot when sepHasDot
	suffixWire []byte // parsedSuffix.Lower().AppendWire(nil), including trailing 0x00 root label
}

// NewAutoPTR validates and compiles an AutoPTR configuration.
func NewAutoPTR(zone Name, prefix, suffix, separator string, ttl uint32) (*AutoPTR, error) {
	isV4 := zone.IsSubdomainOf(inAddrArpaName)
	isV6 := zone.IsSubdomainOf(ip6ArpaName)
	if !isV4 && !isV6 {
		return nil, ErrAutoPTRZone
	}
	suffix = strings.TrimSpace(suffix)
	if suffix == "" || suffix == "." {
		return nil, ErrAutoPTRSuffix
	}
	if !strings.HasSuffix(suffix, ".") {
		suffix += "."
	}
	parsedSuffix, err := ParseName(suffix)
	if err != nil || parsedSuffix.IsRoot() {
		return nil, ErrAutoPTRSuffix
	}
	if separator == "" {
		separator = "-"
	}
	if !validAutoPTRFragment(prefix, false) || !validAutoPTRFragment(separator, true) {
		return nil, ErrAutoPTRConfig
	}
	if ttl == 0 {
		ttl = 3600
	}
	if ttl > MaxTTL {
		return nil, ErrTTL
	}
	lowSuffix := parsedSuffix.Lower()
	ap := &AutoPTR{
		Zone:       zone.Lower(),
		Prefix:     prefix,
		Suffix:     lowSuffix.String(),
		Separator:  separator,
		TTL:        ttl,
		isV6:       isV6,
		suffixWire: lowSuffix.AppendWire(nil),
	}
	if lastDot := strings.LastIndexByte(prefix, '.'); lastDot >= 0 {
		wire, ok := encodeAutoPTRLabels(prefix[:lastDot])
		if !ok {
			return nil, ErrAutoPTRConfig
		}
		ap.prefixWire = wire
		ap.prefixTail = prefix[lastDot+1:]
	} else {
		ap.prefixTail = prefix
	}
	if firstDot := strings.IndexByte(separator, '.'); firstDot >= 0 {
		ap.sepHasDot = true
		lastDot := strings.LastIndexByte(separator, '.')
		ap.sepHead = separator[:firstDot]
		ap.sepTail = separator[lastDot+1:]
		if lastDot > firstDot {
			wire, ok := encodeAutoPTRLabels(separator[firstDot+1 : lastDot])
			if !ok {
				return nil, ErrAutoPTRConfig
			}
			ap.sepMidWire = wire
		}
	} else {
		ap.sepTail = separator
	}

	// Verify that a worst-case synthesized hostname is a valid DNS name (label <= 63, total <= 255).
	sample := [16]byte{255, 255, 255, 255}
	if isV6 {
		sample = [16]byte{
			0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		}
	}
	var buf [MaxNameLen]byte
	n, ok := ap.writeTargetWire(&buf, sample)
	if !ok || ValidateData(TypePTR, buf[:n]) != nil {
		return nil, ErrAutoPTRConfig
	}
	return ap, nil
}

func encodeAutoPTRLabels(dotted string) ([]byte, bool) {
	if dotted == "" {
		return nil, false
	}
	out := make([]byte, 0, len(dotted)+1)
	for len(dotted) > 0 {
		label, rest, hasDot := strings.Cut(dotted, ".")
		if len(label) == 0 || len(label) > MaxLabelLen {
			return nil, false
		}
		out = append(out, byte(len(label)&0xff))
		out = append(out, label...)
		if !hasDot {
			break
		}
		dotted = rest
	}
	return out, true
}

func validAutoPTRFragment(s string, allowLeadingDot bool) bool {
	if len(s) > MaxLabelLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' {
			continue
		}
		return false
	}
	if strings.Contains(s, "..") {
		return false
	}
	if !allowLeadingDot && strings.HasPrefix(s, ".") {
		return false
	}
	return true
}

const autoPTRHexDigits = "0123456789abcdef"

func (a *AutoPTR) writeTargetWire(buf *[MaxNameLen]byte, ip [16]byte) (int, bool) {
	maxHostEnd := MaxNameLen - len(a.suffixWire)
	if len(a.prefixWire)+1+len(a.prefixTail) > maxHostEnd {
		return 0, false
	}
	pos := copy(buf[:], a.prefixWire)
	labelStart := pos
	pos++ // reserve length byte for the current label
	pos += copy(buf[pos:], a.prefixTail)

	writeSep := func() bool {
		if !a.sepHasDot {
			if pos+len(a.sepTail) > maxHostEnd {
				return false
			}
			pos += copy(buf[pos:], a.sepTail)
			return true
		}
		if pos+len(a.sepHead)+len(a.sepMidWire)+1+len(a.sepTail) > maxHostEnd {
			return false
		}
		pos += copy(buf[pos:], a.sepHead)
		l := pos - labelStart - 1
		if l <= 0 || l > MaxLabelLen {
			return false
		}
		buf[labelStart] = byte(l)
		pos += copy(buf[pos:], a.sepMidWire)
		labelStart = pos
		pos++
		pos += copy(buf[pos:], a.sepTail)
		return true
	}

	if a.isV6 {
		for g := range 8 {
			if g > 0 && !writeSep() {
				return 0, false
			}
			if pos+4 > maxHostEnd {
				return 0, false
			}
			hi, lo := ip[2*g], ip[2*g+1]
			buf[pos] = autoPTRHexDigits[hi>>4]
			buf[pos+1] = autoPTRHexDigits[hi&0x0f]
			buf[pos+2] = autoPTRHexDigits[lo>>4]
			buf[pos+3] = autoPTRHexDigits[lo&0x0f]
			pos += 4
		}
	} else {
		for g := range 4 {
			if g > 0 && !writeSep() {
				return 0, false
			}
			v := ip[g]
			switch {
			case v >= 100:
				if pos+3 > maxHostEnd {
					return 0, false
				}
				buf[pos] = '0' + v/100
				buf[pos+1] = '0' + (v/10)%10
				buf[pos+2] = '0' + v%10
				pos += 3
			case v >= 10:
				if pos+2 > maxHostEnd {
					return 0, false
				}
				buf[pos] = '0' + v/10
				buf[pos+1] = '0' + v%10
				pos += 2
			default:
				if pos+1 > maxHostEnd {
					return 0, false
				}
				buf[pos] = '0' + v
				pos++
			}
		}
	}

	l := pos - labelStart - 1
	if l <= 0 || l > MaxLabelLen {
		return 0, false
	}
	buf[labelStart] = byte(l)
	pos += copy(buf[pos:], a.suffixWire)
	return pos, true
}

// Synthesize produces a PTR RRset for qname if qname is a valid host reverse name inside a.Zone.
// For non-PTR queries matching a valid reverse host name, or for valid Empty Non-Terminals
// (RFC 8020) strictly below a.Zone, it returns (RRset{}, true, nil) so the caller responds with
// authoritative NODATA instead of NXDOMAIN.
func (a *AutoPTR) Synthesize(qname Name, qtype Type) (rr RRset, exists bool, err error) {
	if a == nil || qname.Equal(a.Zone) || !qname.IsSubdomainOf(a.Zone) {
		return RRset{}, false, nil
	}
	ip, isHost, isENT := parseReverseWire(qname.wire, a.isV6)
	if isENT {
		return RRset{}, true, nil
	}
	if !isHost {
		return RRset{}, false, nil
	}
	if qtype != TypePTR && qtype != TypeANY {
		return RRset{}, true, nil
	}
	var buf [MaxNameLen]byte
	n, ok := a.writeTargetWire(&buf, ip)
	if !ok {
		return RRset{}, false, ErrAutoPTRConfig
	}
	rdata := make([]byte, n)
	copy(rdata, buf[:n])
	return RRset{
		Name: qname,
		Type: TypePTR,
		TTL:  a.TTL,
		data: [][]byte{rdata},
	}, true, nil
}

func parseReverseWire(wire string, isV6 bool) (ip [16]byte, isHost, isENT bool) {
	if !isV6 {
		if len(wire) <= len(inAddrArpaWire) {
			return ip, false, false
		}
		body := wire[:len(wire)-len(inAddrArpaWire)]
		var octets [4]byte
		count := 0
		for i := 0; i < len(body); {
			n := int(body[i])
			if n == 0 || n > 3 || i+1+n > len(body) || count == 4 {
				return ip, false, false
			}
			if n > 1 && body[i+1] == '0' {
				return ip, false, false
			}
			var v uint16
			for j := range n {
				c := body[i+1+j]
				if c < '0' || c > '9' {
					return ip, false, false
				}
				v = v*10 + uint16(c-'0')
			}
			if v > 255 {
				return ip, false, false
			}
			octets[count] = byte(v)
			count++
			i += 1 + n
		}
		if count == 0 {
			return ip, false, false
		}
		if count < 4 {
			return ip, false, true
		}
		ip[0], ip[1], ip[2], ip[3] = octets[3], octets[2], octets[1], octets[0]
		return ip, true, false
	}
	if len(wire) <= len(ip6ArpaWire) {
		return ip, false, false
	}
	body := wire[:len(wire)-len(ip6ArpaWire)]
	if len(body) == 0 || len(body)%2 != 0 || len(body) > 64 {
		return ip, false, false
	}
	count := len(body) / 2
	var nibbles [32]byte
	for k := range count {
		if body[2*k] != 1 {
			return ip, false, false
		}
		n, ok := parseHexByte(body[2*k+1])
		if !ok {
			return ip, false, false
		}
		nibbles[k] = n
	}
	if count < 32 {
		return ip, false, true
	}
	for i := range 16 {
		ip[i] = (nibbles[31-2*i] << 4) | nibbles[30-2*i]
	}
	return ip, true, false
}

func parseHexByte(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}
