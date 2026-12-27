package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func buildProxyV2IPv6(srcIP [16]byte, srcPort uint16, dstIP [16]byte, dstPort uint16, udp bool) []byte {
	hdr := make([]byte, 16+36)
	copy(hdr[:12], proxyV2Sig)
	hdr[12] = 0x21 // v2 PROXY
	if udp {
		hdr[13] = 0x22 // AF_INET6 DGRAM
	} else {
		hdr[13] = 0x21 // AF_INET6 STREAM
	}
	binary.BigEndian.PutUint16(hdr[14:16], 36)
	copy(hdr[16:32], srcIP[:])
	copy(hdr[32:48], dstIP[:])
	binary.BigEndian.PutUint16(hdr[48:50], srcPort)
	binary.BigEndian.PutUint16(hdr[50:52], dstPort)
	return hdr
}

func buildProxyV2IPv4(srcIP [4]byte, srcPort uint16, dstIP [4]byte, dstPort uint16, udp bool) []byte {
	hdr := make([]byte, 16+12)
	copy(hdr[:12], proxyV2Sig)
	hdr[12] = 0x21 // v2 PROXY
	if udp {
		hdr[13] = 0x12 // AF_INET DGRAM
	} else {
		hdr[13] = 0x11 // AF_INET STREAM
	}
	binary.BigEndian.PutUint16(hdr[14:16], 12)
	copy(hdr[16:20], srcIP[:])
	copy(hdr[20:24], dstIP[:])
	binary.BigEndian.PutUint16(hdr[24:26], srcPort)
	binary.BigEndian.PutUint16(hdr[26:28], dstPort)
	return hdr
}

func TestProxyProtocolV1AndV2(t *testing.T) {
	orig := netip.MustParseAddrPort("10.0.0.1:50000")
	dnsPayload := ask("www.example.", dns.TypeA).pack(t)

	t.Run("v2 IPv4 UDP", func(t *testing.T) {
		pkt := append(buildProxyV2IPv4([4]byte{198, 51, 100, 7}, 44444, [4]byte{10, 0, 0, 2}, 53, true), dnsPayload...)
		got, client, stripped, err := parseProxyDatagram(pkt, orig)
		if err != nil || !stripped {
			t.Fatalf("parseProxyDatagram: stripped=%v err=%v", stripped, err)
		}
		if client != netip.MustParseAddrPort("198.51.100.7:44444") {
			t.Fatalf("client = %v", client)
		}
		if len(got) != len(dnsPayload) {
			t.Fatalf("payload len = %d, want %d", len(got), len(dnsPayload))
		}
	})

	t.Run("v1 TCP4", func(t *testing.T) {
		pkt := append([]byte("PROXY TCP4 203.0.113.9 10.0.0.2 12345 53\r\n"), dnsPayload...)
		got, client, stripped, err := parseProxyDatagram(pkt, orig)
		if err != nil || !stripped {
			t.Fatalf("parseProxyDatagram v1: stripped=%v err=%v", stripped, err)
		}
		if client != netip.MustParseAddrPort("203.0.113.9:12345") {
			t.Fatalf("client = %v", client)
		}
		if len(got) != len(dnsPayload) {
			t.Fatalf("payload len = %d, want %d", len(got), len(dnsPayload))
		}
	})

	t.Run("v1 TCP6", func(t *testing.T) {
		pkt := append([]byte("PROXY TCP6 2001:db8::9 2001:db8::2 54321 53\r\n"), dnsPayload...)
		_, client, stripped, err := parseProxyDatagram(pkt, orig)
		if err != nil || !stripped {
			t.Fatalf("parseProxyDatagram v1 TCP6: stripped=%v err=%v", stripped, err)
		}
		if client != netip.MustParseAddrPort("[2001:db8::9]:54321") {
			t.Fatalf("client = %v", client)
		}
	})

	t.Run("plain datagram without proxy header passes through", func(t *testing.T) {
		got, client, stripped, err := parseProxyDatagram(dnsPayload, orig)
		if err != nil || stripped || client != orig || len(got) != len(dnsPayload) {
			t.Fatalf("unexpected passthrough: stripped=%v client=%v err=%v", stripped, client, err)
		}
	})

	t.Run("malformed v2 header rejected", func(t *testing.T) {
		bad := append(append([]byte{}, proxyV2Sig...), 0x21, 0x11, 0x00, 0x04, 1, 2, 3, 4)
		if _, _, _, err := parseProxyDatagram(bad, orig); err == nil {
			t.Fatal("expected error for malformed v2 header")
		}
	})

	t.Run("TCP stream v1 and v2 and passthrough", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			header []byte
			want   netip.AddrPort
		}{
			{"v2", buildProxyV2IPv4([4]byte{198, 51, 100, 22}, 33333, [4]byte{10, 0, 0, 2}, 53, false), netip.MustParseAddrPort("198.51.100.22:33333")},
			{"v1", []byte("PROXY TCP4 203.0.113.44 10.0.0.2 22222 53\r\n"), netip.MustParseAddrPort("203.0.113.44:22222")},
			{"plain", nil, orig},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c1, c2 := net.Pipe()
				defer func() { _ = c1.Close(); _ = c2.Close() }()
				go func() {
					_, _ = c1.Write(append(append([]byte{}, tc.header...), dnsPayload...))
				}()
				stream, client, err := readProxyStream(c2, orig)
				if err != nil {
					t.Fatalf("readProxyStream: %v", err)
				}
				if client != tc.want {
					t.Fatalf("client = %v, want %v", client, tc.want)
				}
				got := make([]byte, len(dnsPayload))
				n := 0
				for n < len(got) {
					k, err := stream.Read(got[n:])
					if err != nil {
						t.Fatalf("read payload: %v", err)
					}
					n += k
				}
			})
		}
	})
}

func TestFirewallMatchingAndZeroAllocs(t *testing.T) {
	fw, err := CompileFirewall([]string{
		"cidr:203.0.113.0/24",
		"qtype:ANY",
		"qname:*.bad.example",
		"cidr:198.51.100.0/24 qtype:TXT qname:flood.example",
	})
	if err != nil {
		t.Fatalf("CompileFirewall: %v", err)
	}

	z := zoneOf(t, "example.", "@ SOA ns1 admin 1 3600 600 86400 300\n@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2.2\nflood TXT \"ok\"\nsub.bad A 192.0.2.3\n")
	r := NewResponderWithOptions(ResponderOptions{Source: zonesOf(z), Firewall: fw})

	qWWW := ask("www.example.", dns.TypeA).pack(t)
	qANY := ask("www.example.", dns.TypeANY).pack(t)
	qBad := ask("a.b.bad.example.", dns.TypeA).pack(t)
	qFlood := ask("flood.example.", dns.TypeTXT).pack(t)

	// Allowed query succeeds.
	buf := make([]byte, MaxUDPSize)
	rep := r.Respond(buf, Query{Message: qWWW, Source: netip.MustParseAddr("192.0.2.10"), Transport: UDP})
	if rep.Message == nil || rep.RCode != dns.RCodeNoError {
		t.Fatalf("allowed query failed: %+v", rep)
	}

	// Blocked by CIDR.
	if rep := r.Respond(buf, Query{Message: qWWW, Source: netip.MustParseAddr("203.0.113.5"), Transport: UDP}); rep.Message != nil {
		t.Fatalf("expected silent drop by CIDR, got %d bytes", len(rep.Message))
	}
	// Blocked by QTYPE.
	if rep := r.Respond(buf, Query{Message: qANY, Source: netip.MustParseAddr("192.0.2.10"), Transport: UDP}); rep.Message != nil {
		t.Fatalf("expected silent drop by QTYPE ANY, got %d bytes", len(rep.Message))
	}
	// Blocked by wildcard QNAME.
	if rep := r.Respond(buf, Query{Message: qBad, Source: netip.MustParseAddr("192.0.2.10"), Transport: UDP}); rep.Message != nil {
		t.Fatalf("expected silent drop by QNAME wildcard, got %d bytes", len(rep.Message))
	}
	// Combined rule: only matches when all 3 clauses hold.
	if rep := r.Respond(buf, Query{Message: qFlood, Source: netip.MustParseAddr("192.0.2.10"), Transport: UDP}); rep.Message == nil {
		t.Fatal("combined rule should not drop non-matching CIDR")
	}
	if rep := r.Respond(buf, Query{Message: qFlood, Source: netip.MustParseAddr("198.51.100.7"), Transport: UDP}); rep.Message != nil {
		t.Fatalf("expected silent drop by combined rule, got %d bytes", len(rep.Message))
	}
	if got := r.FirewallDropped(); got != 4 {
		t.Fatalf("FirewallDropped = %d, want 4", got)
	}

	// Zero allocations on Firewall.Match hot path.
	src := netip.MustParseAddr("192.0.2.10")
	allocs := testing.AllocsPerRun(100, func() {
		_ = fw.Match(src, qWWW)
	})
	if allocs > 0 {
		t.Fatalf("Firewall.Match allocs = %v, want 0", allocs)
	}

	// Hot reload via SetFirewall(nil) unblocks immediately.
	r.SetFirewall(nil)
	if rep := r.Respond(buf, Query{Message: qANY, Source: netip.MustParseAddr("203.0.113.5"), Transport: UDP}); rep.Message == nil {
		t.Fatal("after SetFirewall(nil), query should no longer be dropped")
	}
}

func frameTCPQuery(q []byte) []byte {
	out := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(out[:2], uint16(len(q)&0xffff))
	copy(out[2:], q)
	return out
}

func openProxiedTCPAndQuery(t *testing.T, addr string, proxyHdr, framedQuery []byte) net.Conn {
	t.Helper()
	var d net.Dialer
	c, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	if err := c.SetDeadline(time.Now().Add(patience)); err != nil {
		_ = c.Close()
		t.Fatalf("SetDeadline: %v", err)
	}
	payload := append(append([]byte(nil), proxyHdr...), framedQuery...)
	if _, err := c.Write(payload); err != nil {
		_ = c.Close()
		t.Fatalf("write proxied query: %v", err)
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		_ = c.Close()
		t.Fatalf("read reply length: %v", err)
	}
	reply := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(c, reply); err != nil {
		_ = c.Close()
		t.Fatalf("read reply body: %v", err)
	}
	var m dns.Message
	if err := m.Unpack(reply); err != nil {
		_ = c.Close()
		t.Fatalf("unpack reply: %v", err)
	}
	if m.Header.RCode != dns.RCodeNoError {
		_ = c.Close()
		t.Fatalf("reply rcode = %s, want NOERROR", m.Header.RCode)
	}
	return c
}

func expectProxiedTCPRefused(t *testing.T, addr string, proxyHdr, framedQuery []byte) {
	t.Helper()
	var d net.Dialer
	c, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	payload := append(append([]byte(nil), proxyHdr...), framedQuery...)
	_, _ = c.Write(payload)
	var b [2]byte
	n, err := io.ReadFull(c, b[:])
	if err == nil {
		t.Fatalf("expected refused connection to close without DNS reply, read %d bytes (%x)", n, b[:n])
	}
}

func TestProxyProtocolTCPPerSourceLimit(t *testing.T) {
	// Use IPv4-mapped IPv6 prefix ::ffff:127.0.0.0/104 to simultaneously verify task 023 preservation.
	l := startAt(t, Options{
		Address:       "127.0.0.1:0",
		ProxyProtocol: []netip.Prefix{netip.MustParsePrefix("::ffff:127.0.0.0/104")},
	}, testTuning())
	addr := l.Addrs()[0].String()
	framedQuery := frameTCPQuery(ask("www.example.", dns.TypeA).pack(t))

	var open []net.Conn
	defer func() {
		for _, c := range open {
			_ = c.Close()
		}
	}()

	// 1. Open 50 TCP connections announcing the same IPv4 client (198.51.100.10) through the proxy.
	v4ClientA := [4]byte{198, 51, 100, 10}
	v4Dst := [4]byte{127, 0, 0, 1}
	for i := range 50 {
		hdr := buildProxyV2IPv4(v4ClientA, uint16(40000+i), v4Dst, 53, false)
		open = append(open, openProxiedTCPAndQuery(t, addr, hdr, framedQuery))
	}
	eventually(t, "50 IPv4 proxied connections active", func() bool {
		return l.Stats().Connections == 50
	})
	if got := l.Stats().ConnectionsRefused; got != 0 {
		t.Fatalf("ConnectionsRefused after 50 IPv4 connections = %d, want 0", got)
	}

	// 51st connection from the same IPv4 client (v2, v1, and IPv4-mapped v2 AF_INET6) must be refused.
	expectProxiedTCPRefused(t, addr, buildProxyV2IPv4(v4ClientA, 41001, v4Dst, 53, false), framedQuery)
	expectProxiedTCPRefused(t, addr, []byte("PROXY TCP4 198.51.100.10 127.0.0.1 41002 53\r\n"), framedQuery)
	mappedA := netip.MustParseAddr("::ffff:198.51.100.10").As16()
	dstV6 := netip.MustParseAddr("::1").As16()
	expectProxiedTCPRefused(t, addr, buildProxyV2IPv6(mappedA, 41003, dstV6, 53, false), framedQuery)

	eventually(t, "ConnectionsRefused == 3 for IPv4 client A", func() bool {
		s := l.Stats()
		return s.ConnectionsRefused == 3 && s.Connections == 50
	})

	// 2. Open 50 TCP connections announcing distinct hosts inside the SAME IPv6 /56 (2001:db8:cafe::/56)
	// through the same trusted proxy — aggregate connections through the proxy now reach 100 (> 50).
	for i := range 50 {
		srcV6 := netip.MustParseAddr(fmt.Sprintf("2001:db8:cafe:%x::%x", i%256, i+1)).As16()
		hdr := buildProxyV2IPv6(srcV6, uint16(42000+i), dstV6, 53, false)
		open = append(open, openProxiedTCPAndQuery(t, addr, hdr, framedQuery))
	}
	eventually(t, "100 aggregate proxied connections active (50 IPv4 + 50 IPv6 /56)", func() bool {
		return l.Stats().Connections == 100
	})

	// 51st connection from another host in the SAME IPv6 /56 must be refused.
	expectProxiedTCPRefused(t, addr, buildProxyV2IPv6(netip.MustParseAddr("2001:db8:cafe:ff::99").As16(), 43001, dstV6, 53, false), framedQuery)
	expectProxiedTCPRefused(t, addr, []byte("PROXY TCP6 2001:db8:cafe:aa::7 2001:db8::1 43002 53\r\n"), framedQuery)

	eventually(t, "ConnectionsRefused == 5 after IPv6 /56 excess", func() bool {
		s := l.Stats()
		return s.ConnectionsRefused == 5 && s.Connections == 100
	})

	// 3. Distinct second IPv4 client and distinct second IPv6 /56 through the same proxy are accepted.
	v4ClientB := [4]byte{198, 51, 100, 20}
	for i := range 5 {
		hdr := buildProxyV2IPv4(v4ClientB, uint16(44000+i), v4Dst, 53, false)
		open = append(open, openProxiedTCPAndQuery(t, addr, hdr, framedQuery))
	}
	for i := range 5 {
		srcV6Other := netip.MustParseAddr(fmt.Sprintf("2001:db8:cafe:100::%x", i+1)).As16()
		hdr := buildProxyV2IPv6(srcV6Other, uint16(45000+i), dstV6, 53, false)
		open = append(open, openProxiedTCPAndQuery(t, addr, hdr, framedQuery))
	}
	eventually(t, "110 aggregate proxied connections active", func() bool {
		return l.Stats().Connections == 110
	})

	// Verify per-source counts in connTable.sources match exact real client prefixes and proxy key is 0.
	l.conns.mu.Lock()
	proxyCount := l.conns.sources[connSource(netip.MustParseAddr("127.0.0.1"))]
	v4ACount := l.conns.sources[netip.MustParsePrefix("198.51.100.10/32")]
	v4BCount := l.conns.sources[netip.MustParsePrefix("198.51.100.20/32")]
	v6ACount := l.conns.sources[netip.MustParsePrefix("2001:db8:cafe::/56")]
	v6BCount := l.conns.sources[netip.MustParsePrefix("2001:db8:cafe:100::/56")]
	sourceKeys := len(l.conns.sources)
	l.conns.mu.Unlock()
	if proxyCount != 0 || v4ACount != 50 || v4BCount != 5 || v6ACount != 50 || v6BCount != 5 || sourceKeys != 4 {
		t.Fatalf("connTable.sources mismatch: proxy=%d v4A=%d v4B=%d v6A=%d v6B=%d keys=%d",
			proxyCount, v4ACount, v4BCount, v6ACount, v6BCount, sourceKeys)
	}

	// 4. Close all connections and verify connTable.sources drains completely back to 0 without leaks.
	for _, c := range open {
		_ = c.Close()
	}
	open = nil
	eventually(t, "all connections closed and connTable.sources empty", func() bool {
		l.conns.mu.Lock()
		defer l.conns.mu.Unlock()
		return l.conns.conns.Len() == 0 && len(l.conns.sources) == 0
	})
}

func TestProxyProtocolConnTableRekeyEdgeCases(t *testing.T) {
	t.Run("stopped and dropped conn do not increment refused or leak", func(t *testing.T) {
		var l Listener
		l.SetProxyProtocol([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")})
		tun := defaultTuning()
		tun.perSource = 2
		tab := newConnTable(tun)

		c1 := &conn{l: &l, peer: netip.MustParseAddr("10.0.0.1")}
		if added, _ := tab.add(c1); !added {
			t.Fatal("add c1 failed")
		}
		// Remove c1 first (simulating eviction before rekey).
		tab.remove(c1)
		if tab.rekey(c1, netip.MustParseAddr("198.51.100.1")) {
			t.Fatal("rekey on dropped conn should return false")
		}
		if s := tab.stats(); s.Connections != 0 || s.ConnectionsRefused != 0 || len(tab.sources) != 0 {
			t.Fatalf("after rekey on dropped conn: stats=%+v sources=%v", s, tab.sources)
		}

		c2 := &conn{l: &l, peer: netip.MustParseAddr("10.0.0.1")}
		if added, _ := tab.add(c2); !added {
			t.Fatal("add c2 failed")
		}
		tab.mu.Lock()
		tab.stopped = true
		tab.mu.Unlock()
		if tab.rekey(c2, netip.MustParseAddr("198.51.100.1")) {
			t.Fatal("rekey on stopped table should return false")
		}
		// Proxy trackedSource stays intact so remove(c2) decrements cleanly without underflow.
		tab.remove(c2)
		if s := tab.stats(); s.Connections != 0 || s.ConnectionsRefused != 0 || len(tab.sources) != 0 {
			t.Fatalf("after stopped rekey + remove: stats=%+v sources=%v", s, tab.sources)
		}
	})

	t.Run("IPv6 client sharing /56 with trusted IPv6 proxy still enforces perSource", func(t *testing.T) {
		var l Listener
		l.SetProxyProtocol([]netip.Prefix{netip.MustParsePrefix("2001:db8:1:2::1/128")})
		tun := defaultTuning()
		tun.perSource = 2
		tab := newConnTable(tun)

		proxyIP := netip.MustParseAddr("2001:db8:1:2::1")
		clientIP := netip.MustParseAddr("2001:db8:1:2::99") // same /56, NOT trusted

		var kept []*conn
		for range 2 {
			c := &conn{l: &l, peer: proxyIP}
			if added, _ := tab.add(c); !added {
				t.Fatal("add proxied IPv6 conn failed")
			}
			if !tab.rekey(c, clientIP) {
				t.Fatal("rekey within perSource should succeed")
			}
			kept = append(kept, c)
		}

		// 3rd connection for untrusted clientIP sharing /56 with proxyIP must be refused.
		c3 := &conn{l: &l, peer: proxyIP}
		if added, _ := tab.add(c3); !added {
			t.Fatal("add c3 from trusted proxy failed")
		}
		if tab.rekey(c3, clientIP) {
			t.Fatal("rekey c3 exceeding perSource in shared /56 must fail")
		}
		tab.remove(c3)
		if s := tab.stats(); s.Connections != 2 || s.ConnectionsRefused != 1 {
			t.Fatalf("after c3 refusal: stats=%+v, want conns=2 refused=1", s)
		}

		// Chained trusted proxy IP (proxyIP itself, e.g. LOCAL/passthrough) stays exempt.
		cTrusted := &conn{l: &l, peer: proxyIP}
		if added, _ := tab.add(cTrusted); !added {
			t.Fatal("add trusted passthrough failed")
		}
		if !tab.rekey(cTrusted, proxyIP) {
			t.Fatal("rekey for trusted proxyIP itself should stay exempt")
		}
		kept = append(kept, cTrusted)

		for _, c := range kept {
			tab.remove(c)
		}
		if len(tab.sources) != 0 || tab.conns.Len() != 0 {
			t.Fatalf("connTable leaked after cleanup: conns=%d sources=%v", tab.conns.Len(), tab.sources)
		}
	})

	t.Run("DoT connection from IP in dns.proxy_protocol is not exempt from perSource", func(t *testing.T) {
		var l Listener
		l.SetProxyProtocol([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")})
		tun := defaultTuning()
		tun.perSource = 1
		tab := newConnTable(tun)

		c1 := &conn{l: &l, peer: netip.MustParseAddr("10.0.0.1"), tls: &tls.Conn{}}
		if added, _ := tab.add(c1); !added {
			t.Fatal("first DoT conn should be accepted")
		}
		c2 := &conn{l: &l, peer: netip.MustParseAddr("10.0.0.1"), tls: &tls.Conn{}}
		if added, _ := tab.add(c2); added {
			t.Fatal("second DoT conn from IP in dns.proxy_protocol must be refused by perSource=1")
		}
		tab.remove(c1)
		if s := tab.stats(); s.Connections != 0 || s.ConnectionsRefused != 1 || len(tab.sources) != 0 {
			t.Fatalf("after DoT refusal: stats=%+v sources=%v", s, tab.sources)
		}
	})
}

func TestProxyProtocolPerSourceConcurrentWithShutdown(t *testing.T) {
	r, _ := newResponder(testZones(t))
	framedQuery := frameTCPQuery(ask("www.example.", dns.TypeA).pack(t))
	v4Dst := [4]byte{127, 0, 0, 1}

	for range 10 {
		tun := testTuning()
		tun.perSource = 8
		tun.idle = 5 * time.Second
		l := listenAuditRetry(t, t.Context(), Options{
			Address:       "127.0.0.1:0",
			Handler:       r.Respond,
			Logger:        &logs{},
			ProxyProtocol: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		}, tun)
		addr := l.Addrs()[0].String()

		var wg sync.WaitGroup
		var mu sync.Mutex
		conns := make([]net.Conn, 0, 32)
		var d net.Dialer
		ready := make(chan struct{}, 32)

		for i := range uint16(32) {
			wg.Add(1)
			go func(idx uint16) {
				defer wg.Done()
				c, err := d.DialContext(t.Context(), "tcp", addr)
				if err != nil {
					ready <- struct{}{}
					return
				}
				mu.Lock()
				conns = append(conns, c)
				mu.Unlock()
				ready <- struct{}{}

				switch idx % 4 {
				case 0, 1:
					// Flood same IPv4 client (triggers rekey perSource refusal concurrently).
					hdr := buildProxyV2IPv4([4]byte{198, 51, 100, 77}, 50000+idx, v4Dst, 53, false)
					_, _ = c.Write(append(hdr, framedQuery...))
				case 2:
					// Distinct IPv6 client per goroutine.
					srcV6 := netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::1", idx+1)).As16()
					hdr := buildProxyV2IPv6(srcV6, 51000+idx, netip.MustParseAddr("::1").As16(), 53, false)
					_, _ = c.Write(append(hdr, framedQuery...))
				case 3:
					// Stay idle blocked in readProxyStream until Shutdown() (task 025).
				}
			}(i)
		}
		for range 32 {
			<-ready
		}
		start := time.Now()
		shutCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		err := l.Shutdown(shutCtx)
		cancel()
		elapsed := time.Since(start)
		wg.Wait()
		for _, c := range conns {
			_ = c.Close()
		}
		if err != nil {
			t.Fatalf("Shutdown error: %v", err)
		}
		if elapsed > time.Second {
			t.Fatalf("Shutdown stalled for %v on concurrent proxied TCP connections", elapsed)
		}
		l.conns.mu.Lock()
		remConns := l.conns.conns.Len()
		remSources := len(l.conns.sources)
		l.conns.mu.Unlock()
		if remConns != 0 || remSources != 0 {
			t.Fatalf("post-shutdown connTable leak: conns=%d sources=%d", remConns, remSources)
		}
	}
}
