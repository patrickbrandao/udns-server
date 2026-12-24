package server

import (
	"context"
	"net/netip"
	"sync"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
	"github.com/patrickbrandao/udns-server/internal/geoip"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func buildECSQuery(t *testing.T, qnameStr string, qtype dns.Type, do bool, optRaw []byte) []byte {
	t.Helper()
	var b dns.Builder
	buf := make([]byte, dns.MaxMessageLen)
	b.Reset(buf, dns.Header{ID: 0x1337, RecursionDesired: true})
	if err := b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: do, Options: dns.Options(optRaw)}); err != nil {
		t.Fatalf("SetEDNS: %v", err)
	}
	qname := name(t, qnameStr)
	if err := b.AddQuestion(dns.Question{Name: qname, Type: qtype, Class: dns.ClassIN}); err != nil {
		t.Fatalf("AddQuestion: %v", err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return append([]byte(nil), wire...)
}

func unpackReply(t *testing.T, raw []byte) dns.Message {
	t.Helper()
	var m dns.Message
	if err := m.Unpack(raw); err != nil {
		t.Fatalf("Unpack reply: %v", err)
	}
	return m
}

func replyFirstA(t *testing.T, m *dns.Message) string {
	t.Helper()
	for r := range m.Records(dns.SectionAnswer) {
		if r.Type == dns.TypeA && len(r.Data) == 4 {
			return netip.AddrFrom4([4]byte(r.Data)).String()
		}
	}
	t.Fatalf("no A record in answer (rcode=%v)", m.Header.RCode)
	return ""
}

type simpleGeoIP map[netip.Addr]string

func (g simpleGeoIP) Country(ip netip.Addr) (string, bool) {
	c, ok := g[ip]
	return c, ok
}

func setupECSZone(t *testing.T, s *signing) dns.Name {
	t.Helper()
	s.zone("example.com", 0)
	s.set("example.com", "www", dns.TypeA, "203.0.113.10")
	z := name(t, "example.com.")

	enc := func(vd store.ViewData) []byte {
		b, err := store.EncodeViewData(vd)
		must(t, err)
		return b
	}
	s.commit(
		store.EditItem{Key: store.ZoneViewKey(z, "corp"), Value: store.Value{Data: enc(store.ViewData{Priority: 10, Networks: []string{"192.0.2.0/24"}, Private: true})}},
		store.EditItem{Key: store.ZoneViewKey(z, "eu"), Value: store.Value{Data: enc(store.ViewData{Priority: 20, Networks: []string{"198.51.100.0/24"}})}},
		store.EditItem{Key: store.ZoneViewKey(z, "br"), Value: store.Value{Data: enc(store.ViewData{Priority: 30, Countries: []string{"BR"}})}},
		store.EditItem{Key: store.ZoneViewKey(z, "v6"), Value: store.Value{Data: enc(store.ViewData{Priority: 40, Networks: []string{"2001:db8:abcd::/48"}})}},
	)
	s.setView("example.com", "corp", "www", dns.TypeA, "192.0.2.50")
	s.setView("example.com", "eu", "www", dns.TypeA, "198.51.100.50")
	s.setView("example.com", "br", "www", dns.TypeA, "203.0.113.77")
	s.setView("example.com", "v6", "www", dns.TypeA, "203.0.113.66")
	return z
}

func TestF13ECSViewSelectionPrivacyAndSecurity(t *testing.T) {
	ctx := context.Background()
	s := newSigning(t)
	zone := setupECSZone(t, s)

	var mmdb testMMDBBuilder
	mmdb.addCountry("198.51.100.128/25", "US")
	mmdb.addCountry("203.0.113.0/24", "BR")
	mmdb.addCountry("2001:db8:1111::/48", "BR")
	geoDB, err := geoip.Parse(mmdb.build())
	must(t, err)

	var logMu sync.Mutex
	var logged []QueryLogEvent
	resp := NewResponderWithOptions(ResponderOptions{
		Source: s.Store,
		GeoIP:  geoDB,
		Logger: &logs{},
		OnQueryLog: func(ev QueryLogEvent) {
			logMu.Lock()
			logged = append(logged, ev)
			logMu.Unlock()
		},
	})
	resp.SetLogging(true, false)

	ask := func(src string, opt []byte) (Reply, dns.Message) {
		t.Helper()
		q := buildECSQuery(t, "www.example.com.", dns.TypeA, false, opt)
		buf := make([]byte, dns.MaxMessageLen)
		rep := resp.Respond(buf, Query{
			Message:   q,
			Source:    netip.MustParseAddr(src),
			Port:      54321,
			Transport: UDP,
		})
		return rep, unpackReply(t, rep.Message)
	}

	// 1. Malformed ECS option -> FORMERR even while ecs_enabled=false!
	malformedOpt := []byte{0, 8, 0, 2, 0, 1} // truncated ECS (<4 bytes)
	rep, msg := ask("203.0.113.5", malformedOpt)
	if rep.RCode != dns.RCodeFormErr || msg.Header.RCode != dns.RCodeFormErr {
		t.Fatalf("malformed ECS: rcode=%v, want FORMERR", rep.RCode)
	}

	// 2. While ecs_enabled=false (default), ECS is ignored, no ECS echoed, no ECS logged.
	euECS := (dns.ECS{Family: dns.ECSFamIPv4, SourcePrefix: 32, Addr: netip.MustParseAddr("198.51.100.42")}).AppendWire(nil)
	rep, msg = ask("192.0.2.9", euECS)
	if got := replyFirstA(t, &msg); got != "192.0.2.50" {
		t.Fatalf("ecs_enabled=false: got A=%s, want 192.0.2.50 (transport IP corp view)", got)
	}
	if _, has, _ := msg.EDNS.Options.FirstECS(); has {
		t.Fatal("ecs_enabled=false must not echo ECS option")
	}
	if rep.ECS.IsValid() {
		t.Fatalf("ecs_enabled=false must not set Reply.ECS, got %v", rep.ECS)
	}

	// 3. Opt-in ECS on example.com.
	zi, _ := s.ZoneInfo(store.ZoneKey(zone))
	if _, err := s.SetZoneECS(ctx, store.ZoneECSChange{
		Zone: store.ZoneKey(zone), Base: zi.Version, Enabled: true, Author: "admin", Source: store.SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneECS: %v", err)
	}

	// 4. Public CIDR view selected with IPv4 /32 truncated to /24; SCOPE=min(24,24)=24; logged as /24!
	logMu.Lock()
	logged = nil
	logMu.Unlock()
	rep, msg = ask("203.0.113.5", euECS)
	if got := replyFirstA(t, &msg); got != "198.51.100.50" || rep.View != "eu" {
		t.Fatalf("ECS eu match: A=%s view=%q, want 198.51.100.50 eu", got, rep.View)
	}
	gotECS, has, err := msg.EDNS.Options.FirstECS()
	if err != nil || !has || gotECS.SourcePrefix != 32 || gotECS.ScopePrefix != 24 {
		t.Fatalf("ECS response option = (%+v, %v, %v), want source=32 scope=24", gotECS, has, err)
	}
	if rep.ECS.String() != "198.51.100.0/24" {
		t.Fatalf("Reply.ECS = %q, want 198.51.100.0/24", rep.ECS.String())
	}
	logMu.Lock()
	if len(logged) != 1 || logged[0].ECS.String() != "198.51.100.0/24" {
		t.Fatalf("logged ECS = %+v, want 198.51.100.0/24", logged)
	}
	logMu.Unlock()

	// 5. IPv6 /128 truncated to /56; matched against /48 view -> SCOPE=48; logged as /56!
	v6ECS := (dns.ECS{Family: dns.ECSFamIPv6, SourcePrefix: 128, Addr: netip.MustParseAddr("2001:db8:abcd:1234::99")}).AppendWire(nil)
	rep, msg = ask("203.0.113.5", v6ECS)
	if got := replyFirstA(t, &msg); got != "203.0.113.66" || rep.View != "v6" {
		t.Fatalf("ECS v6 match: A=%s view=%q, want 203.0.113.66 v6", got, rep.View)
	}
	gotECS, has, err = msg.EDNS.Options.FirstECS()
	if err != nil || !has || gotECS.SourcePrefix != 128 || gotECS.ScopePrefix != 48 {
		t.Fatalf("ECS v6 response = (%+v, %v, %v), want source=128 scope=48", gotECS, has, err)
	}
	if rep.ECS.String() != "2001:db8:abcd:1200::/56" {
		t.Fatalf("Reply.ECS v6 = %q, want 2001:db8:abcd:1200::/56", rep.ECS.String())
	}

	// 6. Public GeoIP view selected via MMDB CountryPrefix -> SCOPE=min(effLen, mmdbBits).
	brECS := (dns.ECS{Family: dns.ECSFamIPv4, SourcePrefix: 24, Addr: netip.MustParseAddr("203.0.113.7")}).AppendWire(nil)
	rep, msg = ask("198.51.100.1", brECS)
	if got := replyFirstA(t, &msg); got != "203.0.113.77" || rep.View != "br" {
		t.Fatalf("ECS GeoIP br match: A=%s view=%q, want 203.0.113.77 br", got, rep.View)
	}
	gotECS, has, err = msg.EDNS.Options.FirstECS()
	if err != nil || !has || gotECS.ScopePrefix != 24 {
		t.Fatalf("ECS GeoIP response = (%+v, %v, %v), want scope=24", gotECS, has, err)
	}

	// 7. SPOOFING ATTEMPT against private: true view "corp" (192.0.2.0/24):
	// External resolver (198.51.100.2) sends ECS 192.0.2.10/24 -> MUST NOT match private view "corp"!
	spoofECS := (dns.ECS{Family: dns.ECSFamIPv4, SourcePrefix: 24, Addr: netip.MustParseAddr("192.0.2.10")}).AppendWire(nil)
	rep, msg = ask("198.51.100.2", spoofECS)
	if rep.View == "corp" || replyFirstA(t, &msg) == "192.0.2.50" {
		t.Fatalf("SECURITY VIOLATION: external resolver spoofed private view corp via ECS! view=%q A=%s", rep.View, replyFirstA(t, &msg))
	}
	if got := replyFirstA(t, &msg); got != "203.0.113.10" || rep.View != "" {
		t.Fatalf("spoof fallback: A=%s view=%q, want default 203.0.113.10", got, rep.View)
	}
	// Default view fallback computes distinguishing SCOPE (>0, <=24).
	gotECS, has, err = msg.EDNS.Options.FirstECS()
	if err != nil || !has || gotECS.ScopePrefix == 0 || gotECS.ScopePrefix > 24 {
		t.Fatalf("default fallback ECS = (%+v, %v, %v), want 0 < scope <= 24", gotECS, has, err)
	}

	// 8. Internal client (transport 192.0.2.9) sending public ECS -> STILL matches private view "corp", SCOPE=0!
	rep, msg = ask("192.0.2.9", euECS)
	if rep.View != "corp" || replyFirstA(t, &msg) != "192.0.2.50" {
		t.Fatalf("internal client with public ECS: view=%q A=%s, want corp 192.0.2.50", rep.View, replyFirstA(t, &msg))
	}
	gotECS, has, err = msg.EDNS.Options.FirstECS()
	if err != nil || !has || gotECS.ScopePrefix != 0 {
		t.Fatalf("private view response ECS = (%+v, %v, %v), want scope=0", gotECS, has, err)
	}

	// 9. SOURCE=0 (RFC 7871 §7.2.2): must NOT apply ECS, echoes SOURCE=0 SCOPE=0, no ECS in log.
	zeroECS := (dns.ECS{Family: dns.ECSFamIPv4, SourcePrefix: 0}).AppendWire(nil)
	rep, msg = ask("192.0.2.9", zeroECS)
	if rep.View != "corp" || replyFirstA(t, &msg) != "192.0.2.50" {
		t.Fatalf("SOURCE=0: view=%q A=%s, want corp 192.0.2.50", rep.View, replyFirstA(t, &msg))
	}
	gotECS, has, err = msg.EDNS.Options.FirstECS()
	if err != nil || !has || gotECS.SourcePrefix != 0 || gotECS.ScopePrefix != 0 {
		t.Fatalf("SOURCE=0 reply ECS = (%+v, %v, %v), want source=0 scope=0", gotECS, has, err)
	}
	if rep.ECS.IsValid() {
		t.Fatalf("SOURCE=0 must not set Reply.ECS, got %v", rep.ECS)
	}

	// 10. Non-GeoIPPrefix GeoIP fallback (implements only GeoIP, not GeoIPPrefix).
	respFallback := NewResponderWithOptions(ResponderOptions{
		Source: s.Store,
		GeoIP:  simpleGeoIP{netip.MustParseAddr("203.0.113.0"): "BR"},
		Logger: &logs{},
	})
	qFallback := buildECSQuery(t, "www.example.com.", dns.TypeA, false, brECS)
	repFB := respFallback.Respond(make([]byte, dns.MaxMessageLen), Query{
		Message: qFallback, Source: netip.MustParseAddr("198.51.100.1"), Transport: UDP,
	})
	msgFB := unpackReply(t, repFB.Message)
	if repFB.View != "br" {
		t.Fatalf("simpleGeoIP fallback view = %q, want br", repFB.View)
	}
	if gotECS, has, _ := msgFB.EDNS.Options.FirstECS(); !has || gotECS.ScopePrefix != 24 {
		t.Fatalf("simpleGeoIP fallback ECS = %+v, has=%v, want scope=24", gotECS, has)
	}

	// 11. Zero extra allocations on ECS hot path (logging disabled).
	respNoLog := NewResponderWithOptions(ResponderOptions{Source: s.Store, GeoIP: geoDB, Logger: &logs{}})
	buf := make([]byte, dns.MaxMessageLen)
	qHot := buildECSQuery(t, "www.example.com.", dns.TypeA, false, euECS)
	allocs := testing.AllocsPerRun(50, func() {
		rep := respNoLog.Respond(buf, Query{
			Message:   qHot,
			Source:    netip.MustParseAddr("203.0.113.5"),
			Transport: UDP,
		})
		if rep.RCode != dns.RCodeNoError || rep.View != "eu" {
			t.Fatalf("hot path unexpected reply: rcode=%v view=%q", rep.RCode, rep.View)
		}
	})
	if allocs > 1 {
		t.Errorf("ECS hot path allocs = %v, want <= 1", allocs)
	}
}

func TestF13ECSDNSSECAndRRL(t *testing.T) {
	ctx := context.Background()
	s := newSigning(t)
	zone := setupECSZone(t, s)

	zi, _ := s.ZoneInfo(store.ZoneKey(zone))
	if _, err := s.SetZoneECS(ctx, store.ZoneECSChange{
		Zone: store.ZoneKey(zone), Base: zi.Version, Enabled: true, Author: "admin", Source: store.SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneECS: %v", err)
	}

	// Enable DNSSEC on zone (all views pre-signed with same CSK).
	s.start(s.tuning())
	s.step("example.com", store.EnableDNSSEC)
	d, err := s.DNSSEC(store.ZoneKey(zone))
	must(t, err)
	if len(d.Keys) == 0 {
		t.Fatal("missing DNSSEC key")
	}

	resp := NewResponderWithOptions(ResponderOptions{Source: s.Store, Logger: &logs{}})
	now := s.clock.now()

	// Validate signed ECS response for both public view ("eu") and default view.
	for _, tc := range []struct {
		name   string
		ecsIP  string
		wantA  string
		wantVw string
	}{
		{"eu view", "198.51.100.42", "198.51.100.50", "eu"},
		{"default view", "203.0.113.200", "203.0.113.10", ""},
	} {
		opt := (dns.ECS{Family: dns.ECSFamIPv4, SourcePrefix: 24, Addr: netip.MustParseAddr(tc.ecsIP)}).AppendWire(nil)
		q := buildECSQuery(t, "www.example.com.", dns.TypeA, true, opt)
		rep := resp.Respond(make([]byte, dns.MaxMessageLen), Query{
			Message: q, Source: netip.MustParseAddr("203.0.113.5"), Transport: UDP,
		})
		if rep.View != tc.wantVw {
			t.Fatalf("%s: view = %q, want %q", tc.name, rep.View, tc.wantVw)
		}
		m := unpackReply(t, rep.Message)
		if got := replyFirstA(t, &m); got != tc.wantA {
			t.Fatalf("%s: A = %s, want %s", tc.name, got, tc.wantA)
		}
		if _, has, err := m.EDNS.Options.FirstECS(); err != nil || !has {
			t.Fatalf("%s: missing ECS option in signed reply", tc.name)
		}
		v := validate.Validator{
			Zone: zone,
			Now:  now,
			Keys: [][]byte{d.Keys[0].PublicKey},
		}
		kind, err := v.Message(&m)
		if err != nil || kind != validate.Positive {
			t.Fatalf("%s: DNSSEC validation failed: kind=%v err=%v", tc.name, kind, err)
		}
	}

	// RRL operates strictly on transport IP, NOT on ECS client subnet (D-0060).
	lim := newLimiter(1, 0, nil, s.clock.now)
	transportIP := netip.MustParseAddr("203.0.113.88")
	throttled := false
	for i := range 10 {
		opt := (dns.ECS{
			Family:       dns.ECSFamIPv4,
			SourcePrefix: 24,
			Addr:         netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}),
		}).AppendWire(nil)
		q := buildECSQuery(t, "www.example.com.", dns.TypeA, false, opt)
		rep := resp.Respond(make([]byte, dns.MaxMessageLen), Query{
			Message: q, Source: transportIP, Transport: UDP,
		})
		if v := lim.check(transportIP, &rep); v != pass {
			throttled = true
			break
		}
	}
	if !throttled {
		t.Fatal("expected RRL to throttle repeated queries from same transport IP regardless of distinct ECS subnets")
	}
}
