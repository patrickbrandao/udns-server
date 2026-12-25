package server

import (
	"net"
	"net/netip"
)

// udpBatchMsg holds one datagram in a recvmmsg/sendmmsg batch (specs/005, F16, D-0063).
type udpBatchMsg struct {
	Payload []byte
	OOB     []byte
	Addr    netip.AddrPort
	N       int
	NN      int
}

// udpBatchConn abstracts Linux recvmmsg/sendmmsg batch I/O without external dependencies (D-0024).
type udpBatchConn interface {
	ReadBatch(ms []udpBatchMsg) (int, error)
	WriteBatch(ms []udpBatchMsg) (int, error)
}

// newUDPBatchConn is populated on Linux by batch_linux.go. On non-Linux hosts it remains nil
// and Listener falls back to single-message ReadMsgUDPAddrPort.
var newUDPBatchConn func(c *net.UDPConn, isV6 bool) (udpBatchConn, bool)
