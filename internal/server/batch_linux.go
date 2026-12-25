//go:build linux

package server

import (
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"
)

// Linux syscall numbers for recvmmsg(2) and sendmmsg(2) on supported 64-bit architectures.
func linuxBatchSyscalls() (recvmmsg, sendmmsg uintptr, ok bool) {
	switch runtime.GOARCH {
	case "amd64":
		return 299, 307, true
	case "arm64":
		return 243, 269, true
	default:
		return 0, 0, false
	}
}

// linuxMmsghdr matches Linux struct mmsghdr on 64-bit little-endian architectures (amd64, arm64).
type linuxMmsghdr struct {
	Hdr syscall.Msghdr
	Len uint32
	_   [4]byte
}

// linuxSockaddr holds either sockaddr_in (16 bytes) or sockaddr_in6 (28 bytes).
type linuxSockaddr struct {
	raw [28]byte
}

type linuxUDPBatchConn struct {
	raw         syscall.RawConn
	isV6        bool
	sysRecvmmsg uintptr
	sysSendmmsg uintptr

	rHdrs  []linuxMmsghdr
	rIovs  []syscall.Iovec
	rAddrs []linuxSockaddr
	rInit  bool
	rPrevN int
	rLen   int
	rN     int
	rErr   error
	readFn func(fd uintptr) bool

	wHdrs   []linuxMmsghdr
	wIovs   []syscall.Iovec
	wAddrs  []linuxSockaddr
	wLen    int
	wN      int
	wErr    error
	writeFn func(fd uintptr) bool
}

func init() {
	newUDPBatchConn = func(c *net.UDPConn, isV6 bool) (udpBatchConn, bool) {
		rNum, sNum, ok := linuxBatchSyscalls()
		if !ok || c == nil {
			return nil, false
		}
		raw, err := c.SyscallConn()
		if err != nil {
			return nil, false
		}
		bc := &linuxUDPBatchConn{
			raw:         raw,
			isV6:        isV6,
			sysRecvmmsg: rNum,
			sysSendmmsg: sNum,
		}
		bc.readFn = bc.doRead
		bc.writeFn = bc.doWrite
		return bc, true
	}
}

func (c *linuxUDPBatchConn) ensureRead(n int) {
	if len(c.rHdrs) < n {
		c.rHdrs = make([]linuxMmsghdr, n)
		c.rIovs = make([]syscall.Iovec, n)
		c.rAddrs = make([]linuxSockaddr, n)
		c.rInit = false
	}
}

func (c *linuxUDPBatchConn) ensureWrite(n int) {
	if len(c.wHdrs) < n {
		c.wHdrs = make([]linuxMmsghdr, n)
		c.wIovs = make([]syscall.Iovec, n)
		c.wAddrs = make([]linuxSockaddr, n)
	}
}

func decodeLinuxSockaddr(sa *linuxSockaddr) netip.AddrPort {
	fam := binary.NativeEndian.Uint16(sa.raw[0:2])
	port := binary.BigEndian.Uint16(sa.raw[2:4])
	switch fam {
	case syscall.AF_INET:
		var a4 [4]byte
		copy(a4[:], sa.raw[4:8])
		return netip.AddrPortFrom(netip.AddrFrom4(a4), port)
	case syscall.AF_INET6:
		var a16 [16]byte
		copy(a16[:], sa.raw[8:24])
		return netip.AddrPortFrom(netip.AddrFrom16(a16), port)
	default:
		return netip.AddrPort{}
	}
}

func encodeLinuxSockaddr(sa *linuxSockaddr, ap netip.AddrPort, isV6 bool) uint32 {
	if !isV6 {
		a4 := ap.Addr().Unmap().As4()
		binary.NativeEndian.PutUint16(sa.raw[0:2], syscall.AF_INET)
		binary.BigEndian.PutUint16(sa.raw[2:4], ap.Port())
		copy(sa.raw[4:8], a4[:])
		clear(sa.raw[8:16])
		return 16
	}
	clear(sa.raw[:])
	a16 := ap.Addr().As16()
	binary.NativeEndian.PutUint16(sa.raw[0:2], syscall.AF_INET6)
	binary.BigEndian.PutUint16(sa.raw[2:4], ap.Port())
	copy(sa.raw[8:24], a16[:])
	return 28
}

func (c *linuxUDPBatchConn) initReadSlot(i int, m *udpBatchMsg) {
	c.rIovs[i] = syscall.Iovec{
		Base: &m.Payload[0],
		Len:  uint64(len(m.Payload)),
	}
	h := &c.rHdrs[i]
	h.Len = 0
	h.Hdr = syscall.Msghdr{
		Name:    &c.rAddrs[i].raw[0],
		Namelen: uint32(len(c.rAddrs[i].raw)),
		Iov:     &c.rIovs[i],
		Iovlen:  1,
	}
	if len(m.OOB) > 0 {
		h.Hdr.Control = &m.OOB[0]
		h.Hdr.SetControllen(len(m.OOB))
	}
}

func (c *linuxUDPBatchConn) doRead(fd uintptr) bool {
	for {
		// MSG_DONTWAIT is strictly non-blocking so RawSyscall6 avoids scheduler P park/unpark overhead.
		//nolint:gosec // G103: pointer to pinned mmsghdr slice for Linux recvmmsg(2)
		r1, _, e1 := syscall.RawSyscall6(c.sysRecvmmsg, fd, uintptr(unsafe.Pointer(&c.rHdrs[0])), uintptr(c.rLen), syscall.MSG_DONTWAIT, 0, 0)
		if e1 == syscall.EINTR {
			continue
		}
		if e1 == syscall.EAGAIN || e1 == syscall.EWOULDBLOCK {
			return false
		}
		if e1 != 0 {
			c.rErr = e1
			return true
		}
		c.rN = int(r1)
		return true
	}
}

func (c *linuxUDPBatchConn) doWrite(fd uintptr) bool {
	for {
		// MSG_DONTWAIT is strictly non-blocking so RawSyscall6 avoids scheduler P park/unpark overhead.
		//nolint:gosec // G103: pointer to pinned mmsghdr slice for Linux sendmmsg(2)
		r1, _, e1 := syscall.RawSyscall6(c.sysSendmmsg, fd, uintptr(unsafe.Pointer(&c.wHdrs[0])), uintptr(c.wLen), syscall.MSG_DONTWAIT, 0, 0)
		if e1 == syscall.EINTR {
			continue
		}
		if e1 == syscall.EAGAIN || e1 == syscall.EWOULDBLOCK {
			return false
		}
		if e1 != 0 {
			c.wErr = e1
			return true
		}
		c.wN = int(r1)
		return true
	}
}

func (c *linuxUDPBatchConn) ReadBatch(ms []udpBatchMsg) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	c.ensureRead(len(ms))
	if !c.rInit {
		for i := range ms {
			c.initReadSlot(i, &ms[i])
		}
		c.rInit = true
	} else {
		limit := min(c.rPrevN, len(ms))
		for i := range limit {
			c.initReadSlot(i, &ms[i])
		}
	}
	c.rLen = len(ms)
	c.rN = 0
	c.rErr = nil
	rawErr := c.raw.Read(c.readFn)
	runtime.KeepAlive(ms)
	runtime.KeepAlive(c.rHdrs)
	runtime.KeepAlive(c.rIovs)
	runtime.KeepAlive(c.rAddrs)
	if rawErr != nil {
		c.rPrevN = len(ms)
		return 0, rawErr
	}
	if c.rErr != nil {
		c.rPrevN = len(ms)
		return 0, c.rErr
	}
	c.rPrevN = c.rN
	for i := range c.rN {
		ms[i].N = int(c.rHdrs[i].Len)
		ms[i].NN = int(c.rHdrs[i].Hdr.Controllen) //nolint:gosec // kernel control length <= len(OOB)
		ms[i].Addr = decodeLinuxSockaddr(&c.rAddrs[i])
	}
	return c.rN, nil
}

func (c *linuxUDPBatchConn) WriteBatch(ms []udpBatchMsg) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	c.ensureWrite(len(ms))
	for i := range ms {
		c.wIovs[i] = syscall.Iovec{
			Base: &ms[i].Payload[0],
			Len:  uint64(ms[i].N), //nolint:gosec // N is non-negative response length
		}
		namelen := encodeLinuxSockaddr(&c.wAddrs[i], ms[i].Addr, c.isV6)
		h := &c.wHdrs[i]
		h.Len = 0
		h.Hdr = syscall.Msghdr{
			Name:    &c.wAddrs[i].raw[0],
			Namelen: namelen,
			Iov:     &c.wIovs[i],
			Iovlen:  1,
		}
		if ms[i].NN > 0 && len(ms[i].OOB) >= ms[i].NN {
			h.Hdr.Control = &ms[i].OOB[0]
			h.Hdr.SetControllen(ms[i].NN)
		}
	}
	c.wLen = len(ms)
	c.wN = 0
	c.wErr = nil
	rawErr := c.raw.Write(c.writeFn)
	runtime.KeepAlive(ms)
	runtime.KeepAlive(c.wHdrs)
	runtime.KeepAlive(c.wIovs)
	runtime.KeepAlive(c.wAddrs)
	if rawErr != nil {
		return 0, rawErr
	}
	if c.wErr != nil {
		return 0, c.wErr
	}
	return c.wN, nil
}
