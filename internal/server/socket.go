package server

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"time"
)

// Package syscall does not have these on every system. The product runs on Linux, and macOS is for
// development (D-0027).
var optRecvPktInfo6 = byOS(49, 61) // IPV6_RECVPKTINFO (RFC 3542, section 6.1)

const (
	optMTUDiscover4 = 10 // IP_MTU_DISCOVER, on Linux
	optMTUDiscover6 = 23 // IPV6_MTU_DISCOVER, on Linux
	mtuDiscoverOmit = 5  // IP_PMTUDISC_OMIT and IPV6_PMTUDISC_OMIT, on Linux
	optUserTimeout  = 18 // TCP_USER_TIMEOUT, on Linux
	optLinger2      = 8  // TCP_LINGER2, on Linux
)

// optTCPInfo is TCP_INFO on Linux and TCP_CONNECTION_INFO on macOS. In both, the first byte is the
// state of the connection, which is the lowest one of an int in the machines where the server runs.
var optTCPInfo = byOS(11, 0x106)

func byOS(linux, darwin int) int {
	if runtime.GOOS == "darwin" {
		return darwin
	}
	return linux
}

const (
	udpReceiveBuffer = 1 << 20 // what arrives while every reader is busy; the system may give less
	// What the system keeps for each TCP connection, at each side. It gives up to twice as much.
	// With its own default values, a client that reads nothing would take some megabytes.
	tcpReceiveBuffer = 16 << 10
	tcpSendBuffer    = 16 << 10
	// tcpFinWait is how many seconds the system waits for the other side to close a connection that
	// it has closed, after all was received: FIN-WAIT-2. Its own value is 60.
	tcpFinWait = 10
)

// openUDP opens a UDP socket that tells to which address each message came.
func openUDP(ctx context.Context, addr netip.AddrPort) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		return control(raw, func(fd int) error {
			_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, udpReceiveBuffer)
			if addr.Addr().Is4() {
				if runtime.GOOS == "linux" {
					// An answer always fits the MTU of an interface. With this, a forged
					// ICMP message cannot say otherwise and have it fragmented, which would
					// help who forges answers (RFC 9715, section 3.1).
					_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, optMTUDiscover4, mtuDiscoverOmit)
				}
				return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1)
			}
			if runtime.GOOS == "linux" {
				_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, optMTUDiscover6, mtuDiscoverOmit)
			}
			return syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, optRecvPktInfo6, 1)
		})
	}}
	c, err := lc.ListenPacket(ctx, "udp"+family(addr), addr.String())
	if err != nil {
		return nil, err
	}
	u, ok := c.(*net.UDPConn)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("unexpected UDP socket %T", c)
	}
	return u, nil
}

// openTCP opens a TCP socket. Its connections have the same options, and no keep-alive, since none
// is open without use for long. The system gives up a client that takes no data for the time of
// unread: the limits of the connections end with the process, and without them the system would keep
// the last answers for minutes. And it soon forgets a connection that the client never closes, which
// has no data and is no longer in those limits. One that the client does close is in TIME-WAIT for 60
// seconds, whatever the options.
func openTCP(ctx context.Context, addr netip.AddrPort, unread time.Duration) (*net.TCPListener, error) {
	lc := net.ListenConfig{KeepAlive: -1, Control: func(_, _ string, raw syscall.RawConn) error {
		return control(raw, func(fd int) error {
			if runtime.GOOS == "linux" {
				_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, optUserTimeout, int(unread.Milliseconds()))
				_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, optLinger2, tcpFinWait)
			}
			if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, tcpReceiveBuffer); err != nil {
				return err
			}
			return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, tcpSendBuffer)
		})
	}}
	ln, err := lc.Listen(ctx, "tcp"+family(addr), addr.String())
	if err != nil {
		return nil, err
	}
	t, ok := ln.(*net.TCPListener)
	if !ok {
		_ = ln.Close()
		return nil, fmt.Errorf("unexpected TCP socket %T", ln)
	}
	return t, nil
}

// sendRest says to the client that there is nothing more to come, and waits until it has received
// all that was sent, or until the connection is broken. It fails at the deadline to write, and when
// the connection is closed meanwhile. It does not poll: the system tells when the state changes.
func sendRest(c *net.TCPConn) error {
	if err := c.CloseWrite(); err != nil {
		return err
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var failed error
	err = raw.Write(func(fd uintptr) bool {
		var state int
		state, failed = tcpState(int(fd))
		return failed != nil || !isSending(state)
	})
	return errors.Join(err, failed)
}

// tcpState returns the state of a connection, whose numbers are the ones of the system.
func tcpState(fd int) (int, error) {
	info, err := syscall.GetsockoptInt(fd, syscall.IPPROTO_TCP, optTCPInfo)
	return info & 0xff, err
}

// isSending reports whether, in a state of a connection whose end was sent, the other side has not
// confirmed that it received everything: FIN-WAIT-1, LAST-ACK and CLOSING (RFC 9293, section
// 3.3.2).
func isSending(state int) bool {
	if runtime.GOOS == "darwin" {
		return 6 <= state && state <= 8
	}
	return state == 4 || state == 9 || state == 11
}

// isNoDescriptor reports whether err means that the process, or the machine, has no file
// descriptors left.
func isNoDescriptor(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
}

func control(raw syscall.RawConn, set func(fd int) error) error {
	var err error
	if cerr := raw.Control(func(fd uintptr) {
		err = set(int(fd))
	}); cerr != nil {
		return cerr
	}
	return err
}

// controlLen is the space for what comes with a UDP message: a struct in_pktinfo or in6_pktinfo.
var controlLen = syscall.CmsgSpace(syscall.SizeofInet6Pktinfo)

// replyControl changes control, which came with a UDP message, into what sends the answer from the
// address that the message was sent to. With a socket on every address, the system would choose
// another one of the machine, and the client would ignore the answer (RFC 2181, section 4).
//
// ok is false for a message to a group of machines: one query would get many answers. Linux tells
// the broadcast address of a subnet by a local address that is not the one in the packet.
func replyControl(control []byte) (reply []byte, ok bool) {
	data := control[min(len(control), syscall.CmsgLen(0)):]
	switch len(control) {
	case syscall.CmsgSpace(syscall.SizeofInet4Pktinfo): // index of the interface, local address, address in the packet
		to := netip.AddrFrom4([4]byte(data[8:12]))
		if to.IsMulticast() || to == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return nil, false
		}
		binary.NativeEndian.PutUint32(data, 0) // the routes say the interface
		switch local := netip.AddrFrom4([4]byte(data[4:8])); {
		case local.IsUnspecified():
			copy(data[4:8], data[8:12]) // macOS leaves the local address out
		case local != to:
			return nil, false
		}
		return control, true
	case syscall.CmsgSpace(syscall.SizeofInet6Pktinfo): // address in the packet, index of the interface
		to := netip.AddrFrom16([16]byte(data[:16]))
		if to.IsMulticast() {
			return nil, false
		}
		if !to.IsLinkLocalUnicast() { // which is only one together with its interface
			binary.NativeEndian.PutUint32(data[16:], 0)
		}
		return control, true
	default:
		return nil, true // the system chooses the address
	}
}
