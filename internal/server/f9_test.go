package server

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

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
