package server

import (
	"net/netip"
	"testing"
)

// TestEveryAddress listens on every address of the machine, and asks at more than one. The answer
// has to come from the address that was asked: a connected socket receives nothing else. It is only
// for Linux, where all of 127.0.0.0/8 is local and the tests run in a container.
func TestEveryAddress(t *testing.T) {
	l := startAt(t, Options{Address: ":0"}, testTuning())
	if len(l.Addrs()) != 2 {
		t.Fatalf("addresses %v", l.Addrs())
	}
	port := l.Addrs()[0].Port()
	for _, ip := range []string{"127.0.0.1", "127.0.0.2", "127.200.3.4", "::1"} {
		for _, network := range []string{"udp", "tcp"} {
			dialAddr(t, netip.AddrPortFrom(netip.MustParseAddr(ip), port), network).wantOpen(network + " " + ip)
		}
	}
}
