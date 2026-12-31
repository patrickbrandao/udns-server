package dns

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	// maxRootHintsBytes caps the size of a root hints file to prevent memory abuse.
	// The official IANA named.root file is ~3.3 KB.
	maxRootHintsBytes = 256 << 10
	// maxRootHintServers caps the number of root server entries accepted from a hints file.
	maxRootHintServers = 64
	// maxRootHintAddrs caps the number of IP addresses per root server entry.
	maxRootHintAddrs = 32
)

// Root hints parsing errors.
var (
	ErrRootHintsTooLarge = errors.New("dns: root hints file exceeds maximum size")
	ErrRootHintsInvalid  = errors.New("dns: invalid root hints")
	ErrNoRootHints       = errors.New("dns: no usable root hints")
)

// RootHint represents a single root name server and its IPv4/IPv6 addresses.
type RootHint struct {
	Name  Name
	Addrs []netip.Addr
}

type rawRootHint struct {
	name string
	ipv4 string
	ipv6 string
}

// ianaRootHints holds the official 13 IANA root name servers (a..m.root-servers.net)
// with their current IPv4 and IPv6 addresses.
var ianaRootHints = [...]rawRootHint{
	{name: "a.root-servers.net.", ipv4: "198.41.0.4", ipv6: "2001:503:ba3e::2:30"},
	{name: "b.root-servers.net.", ipv4: "170.247.170.2", ipv6: "2801:1b8:10::b"},
	{name: "c.root-servers.net.", ipv4: "192.33.4.12", ipv6: "2001:500:2::c"},
	{name: "d.root-servers.net.", ipv4: "199.7.91.13", ipv6: "2001:500:2d::d"},
	{name: "e.root-servers.net.", ipv4: "192.203.230.10", ipv6: "2001:500:a8::e"},
	{name: "f.root-servers.net.", ipv4: "192.5.5.241", ipv6: "2001:500:2f::f"},
	{name: "g.root-servers.net.", ipv4: "192.112.36.4", ipv6: "2001:500:12::d0d"},
	{name: "h.root-servers.net.", ipv4: "198.97.190.53", ipv6: "2001:500:1::53"},
	{name: "i.root-servers.net.", ipv4: "192.36.148.17", ipv6: "2001:7fe::53"},
	{name: "j.root-servers.net.", ipv4: "192.58.128.30", ipv6: "2001:503:c27::2:30"},
	{name: "k.root-servers.net.", ipv4: "193.0.14.129", ipv6: "2001:7fd::1"},
	{name: "l.root-servers.net.", ipv4: "199.7.83.42", ipv6: "2001:500:9f::42"},
	{name: "m.root-servers.net.", ipv4: "202.12.27.33", ipv6: "2001:dc3::35"},
}

var embeddedRootHints = buildEmbeddedRootHints()

func buildEmbeddedRootHints() []RootHint {
	hints := make([]RootHint, 0, len(ianaRootHints))
	for _, raw := range ianaRootHints {
		name, err := ParseName(raw.name)
		if err != nil {
			panic("invalid embedded root hint name: " + err.Error())
		}
		v4 := netip.MustParseAddr(raw.ipv4)
		v6 := netip.MustParseAddr(raw.ipv6)
		hints = append(hints, RootHint{
			Name:  name,
			Addrs: []netip.Addr{v4, v6},
		})
	}
	return hints
}

// DefaultRootHints returns a fresh copy of the 13 embedded official IANA root hints
// (a.root-servers.net through m.root-servers.net, IPv4 and IPv6).
func DefaultRootHints() []RootHint {
	out := make([]RootHint, len(embeddedRootHints))
	for i, h := range embeddedRootHints {
		out[i] = RootHint{
			Name:  h.Name,
			Addrs: slices.Clone(h.Addrs),
		}
	}
	return out
}

// ParseRootHintsFile reads and parses a BIND named.root / zone-format root hints file.
func ParseRootHintsFile(path string) ([]RootHint, error) {
	clean := filepath.Clean(path)
	f, err := os.Open(clean)
	if err != nil {
		return nil, fmt.Errorf("open root hints file: %w", err)
	}
	defer func() { _ = f.Close() }()
	return ParseRootHints(f)
}

// ParseRootHints parses BIND named.root / zone-format root hints (NS, A, AAAA records and
// ';' comments), validating IP addresses and enforcing size and count limits.
func ParseRootHints(r io.Reader) ([]RootHint, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxRootHintsBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read root hints: %w", err)
	}
	if len(raw) > maxRootHintsBytes {
		return nil, ErrRootHintsTooLarge
	}

	var (
		nsOrder []Name
		nsSet   = make(map[string]int) // lower wire -> index in nsOrder
		addrs   = make(map[string][]netip.Addr)
		last    Name
		hasLast bool
	)

	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := stripZoneComment(sc.Text())
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "$") {
			continue
		}

		// Leading whitespace inherits the previous owner name (RFC 1035 §5.1).
		inheritOwner := line[0] == ' ' || line[0] == '\t'
		fields := strings.Fields(trimmed)
		owner, idx, err := parseRootHintOwner(fields, inheritOwner, last, hasLast, lineNo)
		if err != nil {
			return nil, err
		}
		last, hasLast = owner, true

		rrType, rdataIdx, err := parseRootHintType(fields, idx, lineNo)
		if err != nil {
			return nil, err
		}
		if rdataIdx >= len(fields) {
			return nil, fmt.Errorf("%w: line %d: missing rdata", ErrRootHintsInvalid, lineNo)
		}
		if rdataIdx+1 != len(fields) {
			return nil, fmt.Errorf("%w: line %d: unexpected trailing tokens", ErrRootHintsInvalid, lineNo)
		}
		rdata := fields[rdataIdx]

		switch rrType {
		case TypeNS:
			if !owner.IsRoot() {
				continue
			}
			nsName, err := ParseName(rdata)
			if err != nil {
				return nil, fmt.Errorf("%w: line %d: invalid NS target: %w", ErrRootHintsInvalid, lineNo, err)
			}
			key := nsName.Lower().wire
			if _, exists := nsSet[key]; !exists {
				if len(nsOrder) >= maxRootHintServers {
					return nil, fmt.Errorf("%w: too many root servers (max %d)", ErrRootHintsInvalid, maxRootHintServers)
				}
				nsSet[key] = len(nsOrder)
				nsOrder = append(nsOrder, nsName.Lower())
			}
		case TypeA, TypeAAAA:
			addr, err := parseHintAddr(rrType, rdata)
			if err != nil {
				return nil, fmt.Errorf("%w: line %d: %w", ErrRootHintsInvalid, lineNo, err)
			}
			key := owner.Lower().wire
			list := addrs[key]
			if !slices.Contains(list, addr) {
				if len(list) >= maxRootHintAddrs {
					return nil, fmt.Errorf("%w: line %d: too many addresses for %s", ErrRootHintsInvalid, lineNo, owner)
				}
				addrs[key] = append(list, addr)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan root hints: %w", err)
	}

	hints := make([]RootHint, 0, len(nsOrder))
	for _, nsName := range nsOrder {
		if list := addrs[nsName.wire]; len(list) > 0 {
			hints = append(hints, RootHint{
				Name:  nsName,
				Addrs: list,
			})
		}
	}
	if len(hints) == 0 {
		return nil, ErrNoRootHints
	}
	return hints, nil
}

func stripZoneComment(line string) string {
	if idx := strings.IndexByte(line, ';'); idx >= 0 {
		return line[:idx]
	}
	return line
}

func parseRootHintOwner(fields []string, inherit bool, last Name, hasLast bool, lineNo int) (Name, int, error) {
	if inherit {
		if !hasLast {
			return Name{}, 0, fmt.Errorf("%w: line %d: indented record without previous owner", ErrRootHintsInvalid, lineNo)
		}
		return last, 0, nil
	}
	owner, err := ParseName(fields[0])
	if err != nil {
		return Name{}, 0, fmt.Errorf("%w: line %d: invalid owner name: %w", ErrRootHintsInvalid, lineNo, err)
	}
	return owner, 1, nil
}

// parseRootHintType consumes optional TTL and optional IN class (in either order per RFC 1035)
// and returns the RR type and the index of the first RDATA token.
func parseRootHintType(fields []string, idx int, lineNo int) (Type, int, error) {
	seenTTL := false
	seenClass := false
	for idx < len(fields) {
		tok := fields[idx]
		if !seenTTL && isHintDigits(tok) {
			if _, err := strconv.ParseUint(tok, 10, 32); err != nil {
				return 0, 0, fmt.Errorf("%w: line %d: invalid TTL", ErrRootHintsInvalid, lineNo)
			}
			seenTTL = true
			idx++
			continue
		}
		if !seenClass && strings.EqualFold(tok, "IN") {
			seenClass = true
			idx++
			continue
		}
		rrType, err := ParseType(tok)
		if err != nil {
			return 0, 0, fmt.Errorf("%w: line %d: invalid record type %q", ErrRootHintsInvalid, lineNo, tok)
		}
		return rrType, idx + 1, nil
	}
	return 0, 0, fmt.Errorf("%w: line %d: missing record type", ErrRootHintsInvalid, lineNo)
}

func isHintDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

var ipv4Broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

func parseHintAddr(rrType Type, text string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP address %q: %w", text, err)
	}
	if addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || addr == ipv4Broadcast {
		return netip.Addr{}, fmt.Errorf("disallowed IP address %q", text)
	}
	switch rrType {
	case TypeA:
		if !addr.Is4() {
			return netip.Addr{}, fmt.Errorf("record A requires IPv4 address, got %q", text)
		}
	case TypeAAAA:
		if !addr.Is6() || addr.Is4In6() {
			return netip.Addr{}, fmt.Errorf("record AAAA requires IPv6 address, got %q", text)
		}
	}
	return addr, nil
}
