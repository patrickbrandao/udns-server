package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const day = 24 * time.Hour

// durationUnits are the units accepted in durations (specs/016).
var durationUnits = map[string]time.Duration{
	"s": time.Second,
	"m": time.Minute,
	"h": time.Hour,
	"d": day,
}

// parseDuration reads a positive duration made of one or more number and unit pairs,
// such as "30m", "24h", "90d" or "1h30m".
func parseDuration(s string) (time.Duration, error) {
	if s == "" {
		return 0, errors.New("empty duration; use a number and a unit, such as 30m, 24h or 90d")
	}
	var total time.Duration
	rest := s
	for rest != "" {
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		j := i
		for j < len(rest) && (rest[j] < '0' || rest[j] > '9') {
			j++
		}
		if i == 0 || j == i {
			return 0, fmt.Errorf("invalid duration %s; use a number and a unit (s, m, h or d), such as 30m, 24h or 90d", quote(s))
		}
		unit, ok := durationUnits[rest[i:j]]
		if !ok {
			return 0, fmt.Errorf("invalid duration %s: unknown unit %s; use s, m, h or d", quote(s), quote(rest[i:j]))
		}
		n, err := strconv.ParseInt(rest[:i], 10, 64)
		if err != nil || n > int64(math.MaxInt64/unit) || total > math.MaxInt64-time.Duration(n)*unit {
			return 0, fmt.Errorf("invalid duration %s: too long", quote(s))
		}
		total += time.Duration(n) * unit
		rest = rest[j:]
	}
	if total <= 0 {
		return 0, fmt.Errorf("invalid duration %s: must be greater than zero", quote(s))
	}
	return total, nil
}

// formatDuration writes a duration with the largest unit that divides it exactly;
// days only from two days on, so that 24h stays 24h.
func formatDuration(d time.Duration) string {
	switch {
	case d == 0:
		return "0s"
	case d%day == 0 && d >= 2*day:
		return strconv.FormatInt(int64(d/day), 10) + "d"
	case d%time.Hour == 0:
		return strconv.FormatInt(int64(d/time.Hour), 10) + "h"
	case d%time.Minute == 0:
		return strconv.FormatInt(int64(d/time.Minute), 10) + "m"
	default:
		return strconv.FormatInt(int64(d/time.Second), 10) + "s"
	}
}

// sizeUnits are the units accepted in sizes, in powers of 1024.
var sizeUnits = []struct {
	name string
	size int64
}{
	{"TB", 1 << 40},
	{"GB", 1 << 30},
	{"MB", 1 << 20},
	{"KB", 1 << 10},
	{"B", 1},
}

// parseSize reads a positive size such as "100MB" or "1GB". Units are B, KB, MB, GB
// and TB, in powers of 1024, in any letter case.
func parseSize(s string) (int64, error) {
	upper := strings.ToUpper(s)
	for _, u := range sizeUnits {
		num, ok := strings.CutSuffix(upper, u.name)
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(num, 10, 64)
		if err != nil || n <= 0 || num[0] == '+' {
			break
		}
		if n > math.MaxInt64/u.size {
			return 0, fmt.Errorf("invalid size %s: too large", quote(s))
		}
		return n * u.size, nil
	}
	return 0, fmt.Errorf("invalid size %s; use a positive number and a unit (B, KB, MB, GB or TB), such as 100MB or 1GB", quote(s))
}

// formatSize writes a size with the largest unit that divides it exactly.
func formatSize(n int64) string {
	for _, u := range sizeUnits {
		if n != 0 && n%u.size == 0 {
			return strconv.FormatInt(n/u.size, 10) + u.name
		}
	}
	return strconv.FormatInt(n, 10) + "B"
}

// parseBool reads "true" or "false", in any letter case.
func parseBool(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("invalid boolean %s; use true or false", quote(s))
}

// parseInt reads an integer between lo and hi.
func parseInt(s string, lo, hi int) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("invalid number %s; use a whole number from %d to %d", quote(s), lo, hi)
	}
	if n < lo || n > hi {
		return 0, fmt.Errorf("%d is out of range; use a whole number from %d to %d", n, lo, hi)
	}
	return n, nil
}

// validHostname reports whether s is a host name made of letters, digits and hyphens,
// with labels of up to 63 characters and up to 253 characters in all. A final dot is
// allowed.
func validHostname(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// splitHostPort splits host:port and checks that the port is a number from 1 to
// 65535 and the host, when present, an IP address or a host name.
func splitHostPort(s string) (host string, port int, err error) {
	host, portText, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, fmt.Errorf("invalid address %s; use host:port, such as 192.0.2.1:53, [2001:db8::1]:53 or :53", quoteURL(s))
	}
	port, err = strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid address %s: the port must be a number from 1 to 65535", quoteURL(s))
	}
	if host != "" {
		if _, err := netip.ParseAddr(host); err != nil && !validHostname(host) {
			return "", 0, fmt.Errorf("invalid address %s: %s is neither an IP address nor a host name", quoteURL(s), quoteURL(host))
		}
		if strings.Contains(host, "%") {
			return "", 0, fmt.Errorf("invalid address %s: IPv6 zones are not supported", quoteURL(s))
		}
	}
	return host, port, nil
}

// parseListen reads a listening address. The host is optional, and "" turns the
// service off.
func parseListen(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if _, _, err := splitHostPort(s); err != nil {
		return "", err
	}
	return s, nil
}

// parseRemote reads the host:port address of another server; the host is required.
func parseRemote(s string) (string, error) {
	host, _, err := splitHostPort(s)
	if err != nil {
		return "", err
	}
	if host == "" {
		return "", fmt.Errorf("invalid address %s: the host is missing", quoteURL(s))
	}
	return s, nil
}

// parsePrefix reads an IP address or a network in CIDR notation. An address becomes
// a network of a single address.
func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid network %s; use an IP address or a CIDR network, such as 192.0.2.0/24", quote(s))
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid network %s; use an IP address or a CIDR network, such as 192.0.2.0/24", quote(s))
	}
	return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
}

// parseClock reads a time of day as HH:MM.
func parseClock(s string) (ClockTime, error) {
	bad := fmt.Errorf("invalid time %s; use HH:MM in UTC, such as 03:00", quote(s))
	h, m, ok := strings.Cut(s, ":")
	if !ok || len(h) != 2 || len(m) != 2 {
		return ClockTime{}, bad
	}
	hour, err1 := strconv.Atoi(h)
	minute, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || hour < 0 || hour > 23 || minute < 0 || minute > 59 {
		return ClockTime{}, bad
	}
	return ClockTime{Hour: hour, Minute: minute}, nil
}

// errURLCredentials refuses a URL with a user name or password, which would then be
// shown with the configuration.
var errURLCredentials = errors.New("the URL must not contain a user name or password")

// errURLQuery refuses a URL with a query or a fragment, which may hold a token and
// would then be shown with the configuration (D-0053).
var errURLQuery = errors.New("the URL must not contain a query or a fragment (the parts after \"?\" or \"#\")")

// parseURL reads an absolute http or https URL, without credentials, query nor
// fragment. Messages repeat at most the scheme and the host, even of a URL that does
// not parse.
func parseURL(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("invalid URL %s; use an absolute https:// or http:// URL", quoteURL(s))
	}
	if u.User != nil {
		return "", errURLCredentials
	}
	// In a URL that parses, "?" and "#" can only start the query and the fragment;
	// a final "?" or "#" with nothing after it is refused too.
	if strings.ContainsAny(s, "?#") {
		return "", errURLQuery
	}
	return s, nil
}

// parseEmail checks the basic form of an e-mail address.
func parseEmail(s string) (string, error) {
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") || strings.ContainsAny(s, " \t\r\n<>") {
		return "", fmt.Errorf("invalid e-mail address %s", quote(s))
	}
	return s, nil
}

// parseSyslogAddress reads network://host:port, with network udp, tcp or tls.
func parseSyslogAddress(s string) (network, addr string, err error) {
	network, addr, ok := strings.Cut(s, "://")
	if !ok || (network != "udp" && network != "tcp" && network != "tls") {
		return "", "", fmt.Errorf("invalid syslog address %s; use udp://, tcp:// or tls:// and host:port, such as tls://logs.example.net:6514",
			quoteURL(s))
	}
	if _, err := parseRemote(addr); err != nil {
		return "", "", fmt.Errorf("invalid syslog address %s: %w", quoteURL(s), err)
	}
	return network, addr, nil
}

// decodeKey reads a 32-byte key written as 64 hexadecimal digits or in base64,
// standard or URL alphabet, with or without padding. Errors never include the key.
func decodeKey(s string) ([]byte, error) {
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) == 32 {
				return b, nil
			}
			return nil, fmt.Errorf("the key has %d bytes; it must have 32, written as 64 hexadecimal digits or in base64", len(b))
		}
	}
	return nil, errors.New("the key is neither 64 hexadecimal digits nor base64; it must have 32 bytes")
}
