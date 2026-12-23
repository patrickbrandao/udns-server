package server

import (
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestF8DNAMEAndEDEAndShuffle(t *testing.T) {
	zoneText := `
@ SOA ns1.example. admin.example. 1 3600 600 86400 300
@ NS ns1.example.
@ NS ns2.example.
ns1 A 192.0.2.1
ns2 A 192.0.2.2
multi A 192.0.2.10
multi A 192.0.2.11
multi A 192.0.2.12
multi A 192.0.2.13
old DNAME new.example.
www.new A 192.0.2.99
long DNAME ` + strings.Repeat("a", 60) + `.` + strings.Repeat("b", 60) + `.` + strings.Repeat("c", 60) + `.example.
`
	z := zoneOf(t, "example.", zoneText)
	r := NewResponder(zonesOf(z), nil)

	t.Run("DNAME synthesis and in-zone chaining", func(t *testing.T) {
		rep := respond(t, r, ask("www.old.example.", dns.TypeA).pack(t), UDP)
		got := show(t, rep.Message)
		want := "NOERROR AA | old.example. DNAME new.example.; www.old.example. CNAME www.new.example.; www.new.example. A 192.0.2.99;"
		if got != want {
			t.Fatalf("DNAME answer:\n got %s\nwant %s", got, want)
		}
	})

	t.Run("DNAME YXDOMAIN when synthesized target exceeds 255 bytes", func(t *testing.T) {
		qname := strings.Repeat("x", 60) + "." + strings.Repeat("y", 40) + ".long.example."
		rep := respond(t, r, ask(qname, dns.TypeA).pack(t), UDP)
		if rep.RCode != dns.RCodeYXDomain {
			t.Fatalf("RCode = %s, want YXDOMAIN", rep.RCode)
		}
		var m dns.Message
		must(t, m.Unpack(rep.Message))
		var ans []dns.Record
		for rec := range m.Records(dns.SectionAnswer) {
			ans = append(ans, rec)
		}
		if len(ans) != 1 || ans[0].Type != dns.TypeDNAME {
			t.Fatalf("YXDOMAIN answer should contain only the DNAME record, got %v", ans)
		}
	})

	t.Run("EDE emitted on error responses with EDNS", func(t *testing.T) {
		cases := []struct {
			name    string
			q       message
			wantRC  dns.RCode
			wantEDE uint16
		}{
			{"unhosted zone", message{name: "other.net.", typ: dns.TypeA, class: dns.ClassIN, edns: &dns.EDNS{UDPSize: 1232}}, dns.RCodeRefused, dns.EDENotAuthoritative},
			{"AXFR refused", message{name: "example.", typ: dns.TypeAXFR, class: dns.ClassIN, edns: &dns.EDNS{UDPSize: 1232}}, dns.RCodeRefused, dns.EDENotSupported},
			{"NOTIFY notimp", message{header: dns.Header{Opcode: dns.OpcodeNotify}, name: "example.", typ: dns.TypeSOA, class: dns.ClassIN, edns: &dns.EDNS{UDPSize: 1232}}, dns.RCodeNotImp, dns.EDENotSupported},
		}
		for _, tc := range cases {
			rep := respond(t, r, tc.q.pack(t), UDP)
			if rep.RCode != tc.wantRC {
				t.Errorf("%s: RCode = %s, want %s", tc.name, rep.RCode, tc.wantRC)
				continue
			}
			var m dns.Message
			must(t, m.Unpack(rep.Message))
			if !m.HasEDNS {
				t.Errorf("%s: missing OPT record", tc.name)
				continue
			}
			code, _, ok := m.EDNS.Options.FirstEDE()
			if !ok || code != tc.wantEDE {
				t.Errorf("%s: EDE = (%d, %v), want (%d, true)", tc.name, code, ok, tc.wantEDE)
			}
		}
	})

	t.Run("shuffle varies order of multi-record A sets", func(t *testing.T) {
		seen := map[string]bool{}
		q := ask("multi.example.", dns.TypeA).pack(t)
		for range 40 {
			rep := respond(t, r, q, UDP)
			seen[show(t, rep.Message)] = true
		}
		if len(seen) < 2 {
			t.Fatalf("expected shuffled A record orders, got only %d distinct order(s)", len(seen))
		}
	})
}
