package server

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// HAProxy PROXY Protocol v1 and v2 constants (D-0056).
const (
	proxyV1MaxLen = 107
	proxyV2MinLen = 16
	proxyV2MaxLen = 536
)

var (
	proxyV1Prefix = []byte("PROXY ")
	proxyV2Sig    = []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a}

	errProxyHeader = errors.New("malformed PROXY protocol header")
)

// parseProxyDatagram inspects a UDP datagram from a trusted L4 proxy for a leading PROXY
// Protocol v1 or v2 header. If no PROXY signature is present, it returns (msg, orig, false, nil)
// so direct queries from the same CIDR still work. If a signature is present and valid, it strips
// the header and returns the proxied client address/port. If a signature is present but malformed,
// it returns errProxyHeader so the datagram is dropped silently.
func parseProxyDatagram(msg []byte, orig netip.AddrPort) (payload []byte, client netip.AddrPort, stripped bool, err error) {
	if bytes.HasPrefix(msg, proxyV2Sig) {
		addr, consumed, perr := parseProxyV2(msg)
		if perr != nil {
			return nil, netip.AddrPort{}, false, perr
		}
		if !addr.IsValid() {
			return msg[consumed:], orig, true, nil
		}
		return msg[consumed:], addr, true, nil
	}
	if bytes.HasPrefix(msg, proxyV1Prefix) {
		idx := bytes.Index(msg[:min(len(msg), proxyV1MaxLen)], []byte("\r\n"))
		if idx < 0 {
			return nil, netip.AddrPort{}, false, errProxyHeader
		}
		addr, perr := parseProxyV1Line(string(msg[:idx]))
		if perr != nil {
			return nil, netip.AddrPort{}, false, perr
		}
		consumed := idx + 2
		if !addr.IsValid() {
			return msg[consumed:], orig, true, nil
		}
		return msg[consumed:], addr, true, nil
	}
	return msg, orig, false, nil
}

// parseProxyV2 parses a PROXY Protocol v2 binary header from b.
func parseProxyV2(b []byte) (client netip.AddrPort, consumed int, err error) {
	if len(b) < proxyV2MinLen || !bytes.HasPrefix(b, proxyV2Sig) {
		return netip.AddrPort{}, 0, errProxyHeader
	}
	verCmd := b[12]
	if verCmd>>4 != 2 {
		return netip.AddrPort{}, 0, errProxyHeader
	}
	cmd := verCmd & 0x0f
	if cmd != 0x0 && cmd != 0x1 { // LOCAL or PROXY
		return netip.AddrPort{}, 0, errProxyHeader
	}
	famProto := b[13]
	addrLen := int(binary.BigEndian.Uint16(b[14:16]))
	total := proxyV2MinLen + addrLen
	if total > proxyV2MaxLen || total > len(b) {
		return netip.AddrPort{}, 0, errProxyHeader
	}
	if cmd == 0x0 { // LOCAL: keep proxy peer address
		return netip.AddrPort{}, total, nil
	}
	addrBytes := b[16:total]
	switch famProto & 0xf0 {
	case 0x00: // UNSPEC
		return netip.AddrPort{}, total, nil
	case 0x10: // AF_INET
		if len(addrBytes) < 12 {
			return netip.AddrPort{}, 0, errProxyHeader
		}
		var src [4]byte
		copy(src[:], addrBytes[0:4])
		sport := binary.BigEndian.Uint16(addrBytes[8:10])
		return netip.AddrPortFrom(netip.AddrFrom4(src), sport), total, nil
	case 0x20: // AF_INET6
		if len(addrBytes) < 36 {
			return netip.AddrPort{}, 0, errProxyHeader
		}
		var src [16]byte
		copy(src[:], addrBytes[0:16])
		sport := binary.BigEndian.Uint16(addrBytes[32:34])
		return netip.AddrPortFrom(netip.AddrFrom16(src).Unmap(), sport), total, nil
	default:
		return netip.AddrPort{}, 0, errProxyHeader
	}
}

// parseProxyV1Line parses a PROXY Protocol v1 line without trailing CRLF.
func parseProxyV1Line(line string) (netip.AddrPort, error) {
	fields := strings.Split(line, " ")
	if len(fields) < 2 || fields[0] != "PROXY" {
		return netip.AddrPort{}, errProxyHeader
	}
	if fields[1] == "UNKNOWN" {
		return netip.AddrPort{}, nil
	}
	if len(fields) != 6 {
		return netip.AddrPort{}, errProxyHeader
	}
	proto := fields[1]
	if proto != "TCP4" && proto != "TCP6" {
		return netip.AddrPort{}, errProxyHeader
	}
	srcIP, err := netip.ParseAddr(fields[2])
	if err != nil || srcIP.Zone() != "" {
		return netip.AddrPort{}, errProxyHeader
	}
	dstIP, err := netip.ParseAddr(fields[3])
	if err != nil || dstIP.Zone() != "" {
		return netip.AddrPort{}, errProxyHeader
	}
	if proto == "TCP4" && (!srcIP.Is4() || !dstIP.Is4()) {
		return netip.AddrPort{}, errProxyHeader
	}
	if proto == "TCP6" && (!srcIP.Is6() || !dstIP.Is6()) {
		return netip.AddrPort{}, errProxyHeader
	}
	sport, err := strconv.ParseUint(fields[4], 10, 16)
	if err != nil {
		return netip.AddrPort{}, errProxyHeader
	}
	if _, err := strconv.ParseUint(fields[5], 10, 16); err != nil {
		return netip.AddrPort{}, errProxyHeader
	}
	return netip.AddrPortFrom(srcIP.Unmap(), uint16(sport)), nil
}

// readProxyStream checks the beginning of a TCP stream from a trusted proxy for a PROXY v1/v2
// header. If present and valid, it returns the wrapped stream (or original conn) and client addr.
// If no PROXY signature is present, it returns a prefixConn that replays the peeked bytes.
func readProxyStream(c net.Conn, orig netip.AddrPort) (net.Conn, netip.AddrPort, error) {
	var head [proxyV2MinLen]byte
	// Read first 6 bytes to distinguish PROXY v1 ("PROXY ") or v2 (first 6 bytes of sig).
	if _, err := io.ReadFull(c, head[:6]); err != nil {
		return nil, netip.AddrPort{}, err
	}
	if bytes.Equal(head[:6], proxyV2Sig[:6]) {
		if _, err := io.ReadFull(c, head[6:proxyV2MinLen]); err != nil {
			return nil, netip.AddrPort{}, err
		}
		if !bytes.Equal(head[:12], proxyV2Sig) {
			return &prefixConn{Conn: c, prefix: head[:proxyV2MinLen]}, orig, nil
		}
		addrLen := int(binary.BigEndian.Uint16(head[14:16]))
		if proxyV2MinLen+addrLen > proxyV2MaxLen {
			return nil, netip.AddrPort{}, errProxyHeader
		}
		buf := make([]byte, proxyV2MinLen+addrLen)
		copy(buf, head[:proxyV2MinLen])
		if addrLen > 0 {
			if _, err := io.ReadFull(c, buf[proxyV2MinLen:]); err != nil {
				return nil, netip.AddrPort{}, err
			}
		}
		addr, _, err := parseProxyV2(buf)
		if err != nil {
			return nil, netip.AddrPort{}, err
		}
		if !addr.IsValid() {
			return c, orig, nil
		}
		return c, addr, nil
	}
	if bytes.Equal(head[:6], proxyV1Prefix) {
		var line [proxyV1MaxLen]byte
		copy(line[:6], head[:6])
		n := 6
		for n < proxyV1MaxLen {
			if _, err := io.ReadFull(c, line[n:n+1]); err != nil {
				return nil, netip.AddrPort{}, err
			}
			n++
			if n >= 2 && line[n-2] == '\r' && line[n-1] == '\n' {
				addr, err := parseProxyV1Line(string(line[:n-2]))
				if err != nil {
					return nil, netip.AddrPort{}, err
				}
				if !addr.IsValid() {
					return c, orig, nil
				}
				return c, addr, nil
			}
		}
		return nil, netip.AddrPort{}, errProxyHeader
	}
	// Not a PROXY header: replay the 6 peeked bytes transparently.
	return &prefixConn{Conn: c, prefix: head[:6]}, orig, nil
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}
