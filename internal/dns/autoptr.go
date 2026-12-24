package dns

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

var (
	ErrAutoPTRZone   = errors.New("auto-PTR requires a reverse zone under in-addr.arpa or ip6.arpa")
	ErrAutoPTRSuffix = errors.New("auto-PTR suffix must be a valid DNS domain name")
)

// AutoPTR is a pre-compiled dynamic PTR synthesizer for unsigned reverse zones (F11, D-0057).
type AutoPTR struct {
	Zone      Name
	Prefix    string
	Suffix    string
	Separator string
	TTL       uint32
	isV6      bool
}

// NewAutoPTR validates and compiles an AutoPTR configuration.
func NewAutoPTR(zone Name, prefix, suffix, separator string, ttl uint32) (*AutoPTR, error) {
	low := zone.Lower().String()
	isV4 := strings.HasSuffix(low, "in-addr.arpa.")
	isV6 := strings.HasSuffix(low, "ip6.arpa.")
	if !isV4 && !isV6 {
		return nil, ErrAutoPTRZone
	}
	if suffix == "" {
		return nil, ErrAutoPTRSuffix
	}
	if !strings.HasSuffix(suffix, ".") {
		suffix += "."
	}
	if _, err := ParseName(suffix); err != nil {
		return nil, ErrAutoPTRSuffix
	}
	if separator == "" {
		separator = "-"
	}
	if ttl == 0 {
		ttl = 3600
	}
	return &AutoPTR{
		Zone:      zone.Lower(),
		Prefix:    prefix,
		Suffix:    suffix,
		Separator: separator,
		TTL:       ttl,
		isV6:      isV6,
	}, nil
}

// Synthesize produces a PTR RRset for qname if qname is a valid host reverse name inside a.Zone.
// For non-PTR queries matching a valid reverse host name, it returns (RRset{}, true, nil) so the
// caller responds with authoritative NODATA.
func (a *AutoPTR) Synthesize(qname Name, qtype Type) (rr RRset, exists bool, err error) {
	if a == nil || !qname.IsSubdomainOf(a.Zone) {
		return RRset{}, false, nil
	}
	ip, ok := parseReverseName(qname.Lower().String(), a.isV6)
	if !ok {
		return RRset{}, false, nil
	}
	if qtype != TypePTR && qtype != TypeANY {
		return RRset{}, true, nil
	}
	var hostLabel string
	if a.isV6 {
		hostLabel = strings.ReplaceAll(ip.String(), ":", a.Separator)
	} else {
		hostLabel = strings.ReplaceAll(ip.String(), ".", a.Separator)
	}
	target := a.Prefix + hostLabel + "." + a.Suffix
	set, err := ParseRRset(qname, TypePTR, a.TTL, []string{target}, a.Zone)
	if err != nil {
		return RRset{}, false, err
	}
	return set, true, nil
}

func parseReverseName(fqdn string, isV6 bool) (netip.Addr, bool) {
	if !isV6 {
		body, ok := strings.CutSuffix(fqdn, ".in-addr.arpa.")
		if !ok {
			return netip.Addr{}, false
		}
		parts := strings.Split(body, ".")
		if len(parts) != 4 {
			return netip.Addr{}, false
		}
		var b [4]byte
		for i := range 4 {
			v, err := strconv.ParseUint(parts[3-i], 10, 8)
			if err != nil {
				return netip.Addr{}, false
			}
			b[i] = byte(v)
		}
		return netip.AddrFrom4(b), true
	}
	body, ok := strings.CutSuffix(fqdn, ".ip6.arpa.")
	if !ok {
		return netip.Addr{}, false
	}
	parts := strings.Split(body, ".")
	if len(parts) != 32 {
		return netip.Addr{}, false
	}
	var b [16]byte
	for i := range 16 {
		hi, ok1 := parseHexNibble(parts[31-2*i])
		lo, ok2 := parseHexNibble(parts[30-2*i])
		if !ok1 || !ok2 {
			return netip.Addr{}, false
		}
		b[i] = (hi << 4) | lo
	}
	return netip.AddrFrom16(b), true
}

func parseHexNibble(s string) (byte, bool) {
	if len(s) != 1 {
		return 0, false
	}
	c := s[0]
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
