package server

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Firewall evaluates pre-compiled edge DNS drop rules (D-0056) without heap allocations
// on the hot path. A nil *Firewall drops nothing.
type Firewall struct {
	rules   []firewallRule
	dropped atomic.Uint64
}

type firewallRule struct {
	hasCIDR   bool
	cidr      netip.Prefix
	hasQType  bool
	qtype     dns.Type
	hasQName  bool
	wild      bool
	qnameWire string // lowercase wire labels without trailing zero byte
}

// CompileFirewall parses and pre-compiles a slice of dns.firewall rule strings.
func CompileFirewall(rules []string) (*Firewall, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	compiled := make([]firewallRule, 0, len(rules))
	for _, raw := range rules {
		r, err := parseFirewallRule(raw)
		if err != nil {
			return nil, err
		}
		compiled = append(compiled, r)
	}
	return &Firewall{rules: compiled}, nil
}

func parseFirewallRule(raw string) (firewallRule, error) {
	parts := strings.Fields(raw)
	if len(parts) == 0 {
		return firewallRule{}, errors.New("empty firewall rule")
	}
	var r firewallRule
	for _, part := range parts {
		k, v, ok := strings.Cut(part, ":")
		if !ok || v == "" {
			return firewallRule{}, fmt.Errorf("invalid firewall clause %q", part)
		}
		switch strings.ToLower(k) {
		case "cidr":
			pfx, err := parseFirewallPrefix(v)
			if err != nil {
				return firewallRule{}, err
			}
			r.hasCIDR, r.cidr = true, pfx
		case "qtype":
			t, err := dns.ParseType(v)
			if err != nil {
				return firewallRule{}, fmt.Errorf("invalid firewall qtype %q", v)
			}
			r.hasQType, r.qtype = true, t
		case "qname":
			wild := false
			check := v
			if strings.HasPrefix(v, "*.") {
				wild = true
				check = v[2:]
			}
			n, err := dns.ParseName(check)
			if err != nil {
				return firewallRule{}, fmt.Errorf("invalid firewall qname %q: %w", v, err)
			}
			if wild && n.IsRoot() {
				return firewallRule{}, fmt.Errorf("invalid firewall qname %q: wildcard cannot target root", v)
			}
			wire := n.Lower().AppendWire(nil)
			if len(wire) > 0 {
				wire = wire[:len(wire)-1]
			}
			r.hasQName, r.wild, r.qnameWire = true, wild, string(wire)
		default:
			return firewallRule{}, fmt.Errorf("unknown firewall clause %q", k)
		}
	}
	return r, nil
}

// normalizePrefix masks p and converts IPv4-mapped IPv6 prefixes (::ffff:x.x.x.x/N with N >= 96)
// into their equivalent IPv4 prefix (x.x.x.x/(N-96)) so unmapped IPv4 clients match properly.
func normalizePrefix(p netip.Prefix) netip.Prefix {
	p = p.Masked()
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), p.Bits()-96).Masked()
	}
	return p
}

func parseFirewallPrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return normalizePrefix(p), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid firewall cidr %q", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Match reports whether a DNS query from src with wire message msg matches any drop rule.
// It performs zero heap allocations on the hot path.
func (f *Firewall) Match(src netip.Addr, msg []byte) bool {
	if f == nil || len(f.rules) == 0 {
		return false
	}
	if src.IsValid() {
		src = plainAddr(src)
	}
	var (
		parsedQ  bool
		hasQ     bool
		qtype    dns.Type
		qnameBuf [dns.MaxNameLen]byte
		qnameLen int
	)
	for i := range f.rules {
		r := &f.rules[i]
		if r.hasCIDR && (!src.IsValid() || !r.cidr.Contains(src)) {
			continue
		}
		if r.hasQType || r.hasQName {
			if !parsedQ {
				parsedQ = true
				qnameLen, qtype, hasQ = peekWireQuestion(msg, &qnameBuf)
			}
			if !hasQ {
				continue
			}
			if r.hasQType && qtype != r.qtype {
				continue
			}
			if r.hasQName && !matchWireName(qnameBuf[:qnameLen], r.qnameWire, r.wild) {
				continue
			}
		}
		f.dropped.Add(1)
		return true
	}
	return false
}

// Dropped returns the number of DNS queries silently dropped by the firewall.
func (f *Firewall) Dropped() uint64 {
	if f == nil {
		return 0
	}
	return f.dropped.Load()
}

// peekWireQuestion extracts the lowercased wire labels (without trailing zero byte) and QTYPE
// of the first question in a raw DNS message without heap allocations.
func peekWireQuestion(msg []byte, dst *[dns.MaxNameLen]byte) (n int, qtype dns.Type, ok bool) {
	if len(msg) < headerLen || binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return 0, 0, false
	}
	off := headerLen
	for off < len(msg) {
		l := int(msg[off])
		if l == 0 {
			off++
			if off+4 > len(msg) {
				return 0, 0, false
			}
			return n, dns.Type(binary.BigEndian.Uint16(msg[off : off+2])), true
		}
		if l >= 64 || off+1+l >= len(msg) || n+1+l >= len(dst) {
			return 0, 0, false
		}
		dst[n] = byte(l)
		n++
		for j := 1; j <= l; j++ {
			c := msg[off+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			dst[n] = c
			n++
		}
		off += 1 + l
	}
	return 0, 0, false
}

func matchWireName(qwire []byte, pattern string, wild bool) bool {
	if !wild {
		return string(qwire) == pattern
	}
	if len(qwire) < len(pattern) {
		return false
	}
	if len(qwire) == len(pattern) {
		return string(qwire) == pattern
	}
	// Subdomain match: qwire must end with pattern on a label boundary.
	diff := len(qwire) - len(pattern)
	if string(qwire[diff:]) != pattern {
		return false
	}
	// Verify diff is a valid label boundary from the start of qwire.
	pos := 0
	for pos < diff {
		pos += 1 + int(qwire[pos])
	}
	return pos == diff
}
