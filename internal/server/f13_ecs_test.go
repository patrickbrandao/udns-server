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

func TestAudit015ECSScopeRFC7871(t *testing.T) {
	ctx := context.Background()
	s := newSigning(t)
	s.zone("overlap.example", 0)
	s.set("overlap.example", "www", dns.TypeA, "203.0.113.1")
	z := name(t, "overlap.example.")

	enc := func(vd store.ViewData) []byte {
		b, err := store.EncodeViewData(vd)
		must(t, err)
		return b
	}
	// Overlapping CIDR + country views + narrower-than-D-0060 views.
	s.commit(
		store.EditItem{Key: store.ZoneViewKey(z, "narrow25"), Value: store.Value{Data: enc(store.ViewData{Priority: 5, Networks: []string{"198.51.100.0/25", "2001:db8:abcd:1200::/64"}})}},
		store.EditItem{Key: store.ZoneViewKey(z, "p10-cidr"), Value: store.Value{Data: enc(store.ViewData{Priority: 10, Networks: []string{"10.1.2.0/24"}})}},
		store.EditItem{Key: store.ZoneViewKey(z, "p15-us"), Value: store.Value{Data: enc(store.ViewData{Priority: 15, Countries: []string{"US"}})}},
		store.EditItem{Key: store.ZoneViewKey(z, "p20-wide"), Value: store.Value{Data: enc(store.ViewData{Priority: 20, Networks: []string{"10.1.0.0/16"}})}},
		store.EditItem{Key: store.ZoneViewKey(z, "p25-exact24"), Value: store.Value{Data: enc(store.ViewData{Priority: 25, Networks: []string{"198.51.0.0/24"}})}},
		store.EditItem{Key: store.ZoneViewKey(z, "p26-other24"), Value: store.Value{Data: enc(store.ViewData{Priority: 26, Networks: []string{"198.51.100.0/24"}})}},
		store.EditItem{Key: store.ZoneViewKey(z, "p30-br-cidr"), Value: store.Value{Data: enc(store.ViewData{Priority: 30, Networks: []string{"203.0.100.0/24"}})}},
		store.EditItem{Key: store.ZoneViewKey(z, "p35-br"), Value: store.Value{Data: enc(store.ViewData{Priority: 35, Countries: []string{"BR"}})}},
		store.EditItem{Key: store.ZoneViewKey(z, "p40-multi"), Value: store.Value{Data: enc(store.ViewData{Priority: 40, Networks: []string{"10.2.0.0/16", "10.2.3.0/24"}})}},
	)
	s.setView("overlap.example", "narrow25", "www", dns.TypeA, "203.0.113.5")
	s.setView("overlap.example", "p10-cidr", "www", dns.TypeA, "203.0.113.10")
	s.setView("overlap.example", "p15-us", "www", dns.TypeA, "203.0.113.15")
	s.setView("overlap.example", "p20-wide", "www", dns.TypeA, "203.0.113.20")
	s.setView("overlap.example", "p25-exact24", "www", dns.TypeA, "203.0.113.25")
	s.setView("overlap.example", "p26-other24", "www", dns.TypeA, "203.0.113.26")
	s.setView("overlap.example", "p30-br-cidr", "www", dns.TypeA, "203.0.113.30")
	s.setView("overlap.example", "p35-br", "www", dns.TypeA, "203.0.113.35")
	s.setView("overlap.example", "p40-multi", "www", dns.TypeA, "203.0.113.40")

	zi, _ := s.ZoneInfo(store.ZoneKey(z))
	if _, err := s.SetZoneECS(ctx, store.ZoneECSChange{
		Zone: store.ZoneKey(z), Base: zi.Version, Enabled: true, Author: "admin", Source: store.SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneECS: %v", err)
	}

	var mmdb testMMDBBuilder
	mmdb.addCountry("10.1.4.0/24", "US")
	mmdb.addCountry("203.0.0.0/16", "BR")
	mmdb.addCountry("198.18.0.0/24", "BR")
	mmdb.addCountry("198.19.0.0/20", "BR")
	mmdb.addCountry("198.51.200.0/25", "BR")
	geoDB, err := geoip.Parse(mmdb.build())
	must(t, err)

	resp := NewResponderWithOptions(ResponderOptions{
		Source: s.Store,
		GeoIP:  geoDB,
		Logger: &logs{},
	})

	ask := func(fam uint16, srcPrefix uint8, ip string) (Reply, dns.ECS) {
		t.Helper()
		opt := (dns.ECS{Family: fam, SourcePrefix: srcPrefix, Addr: netip.MustParseAddr(ip)}).AppendWire(nil)
		q := buildECSQuery(t, "www.overlap.example.", dns.TypeA, false, opt)
		rep := resp.Respond(make([]byte, dns.MaxMessageLen), Query{
			Message:   q,
			Source:    netip.MustParseAddr("192.0.2.99"),
			Transport: UDP,
		})
		msg := unpackReply(t, rep.Message)
		gotECS, has, err := msg.EDNS.Options.FirstECS()
		if err != nil || !has {
			t.Fatalf("ECS option missing or malformed: has=%v err=%v", has, err)
		}
		return rep, gotECS
	}

	// (a) Overlapping public CIDR views: P10 10.1.2.0/24 inside P20 10.1.0.0/16.
	// 10.1.3.5/24 matches P20, MUST NOT return SCOPE=16 (would cover 10.1.2.0/24); needs SCOPE=24.
	rep, gotECS := ask(dns.ECSFamIPv4, 24, "10.1.3.5")
	if rep.View != "p20-wide" || gotECS.ScopePrefix != 24 {
		t.Errorf("P20 adjacent to P10: view=%q scope=%d, want p20-wide scope=24", rep.View, gotECS.ScopePrefix)
	}
	// 10.1.50.5/24 matches P20; differs from 10.1.2.0/24 and 10.1.4.0/24 at bit 19 (50=00110010 vs 2/4=00000xxx).
	rep, gotECS = ask(dns.ECSFamIPv4, 24, "10.1.50.5")
	if rep.View != "p20-wide" || gotECS.ScopePrefix != 19 {
		t.Errorf("P20 far from P10/P15: view=%q scope=%d, want p20-wide scope=19", rep.View, gotECS.ScopePrefix)
	}

	// (b) Overlapping public Country view P15 (US at 10.1.4.0/24) inside P20 CIDR 10.1.0.0/16.
	// 10.1.5.5/24 matches P20; differs from 10.1.4.0/24 (MMDB US) at bit 24 -> SCOPE=24.
	rep, gotECS = ask(dns.ECSFamIPv4, 24, "10.1.5.5")
	if rep.View != "p20-wide" || gotECS.ScopePrefix != 24 {
		t.Errorf("P20 adjacent to P15 US country: view=%q scope=%d, want p20-wide scope=24", rep.View, gotECS.ScopePrefix)
	}

	// Overlapping P30 CIDR 203.0.100.0/24 inside P35 Country BR (203.0.0.0/16).
	// 203.0.113.5/24 matches P35 (mmdb=16), differs from 203.0.100.0/24 at bit 20 -> SCOPE=20.
	rep, gotECS = ask(dns.ECSFamIPv4, 24, "203.0.113.5")
	if rep.View != "p35-br" || gotECS.ScopePrefix != 20 {
		t.Errorf("P35 BR with higher-priority P30 CIDR: view=%q scope=%d, want p35-br scope=20", rep.View, gotECS.ScopePrefix)
	}

	// (c) Shorter ECS prefix (/16) whose truncated address falls inside a public /24 (or /20 MMDB) view
	// (effLen < prefixLen <= maxPriv): per RFC 7871 §7.3.1 (task 032, preserving D-0060), that public
	// view MUST match and return SCOPE > SOURCE rather than serving the default/broader view with
	// SCOPE=24/20 and poisoning the ignored view's cache.
	rep, gotECS = ask(dns.ECSFamIPv4, 16, "198.51.0.0")
	if rep.View != "p25-exact24" || gotECS.SourcePrefix != 16 || gotECS.ScopePrefix != 24 {
		t.Errorf("ECS /16 vs /24 view: view=%q src=%d scope=%d, want p25-exact24 src=16 scope=24", rep.View, gotECS.SourcePrefix, gotECS.ScopePrefix)
	}
	if msg := unpackReply(t, rep.Message); replyFirstA(t, &msg) != "203.0.113.25" {
		t.Errorf("ECS /16 vs /24 view: A=%s, want 203.0.113.25 (p25-exact24)", replyFirstA(t, &msg))
	}
	// Same /16 prefix when a broader P20 (/16) exists below P10 (/24): P10 matches with SCOPE=24 (> SOURCE=16),
	// preventing P20's answer from poisoning 198.51.0.0/24 in cache.
	s.zone("nested16.example", 0)
	s.set("nested16.example", "www", dns.TypeA, "203.0.113.1")
	zn := name(t, "nested16.example.")
	s.commit(
		store.EditItem{Key: store.ZoneViewKey(zn, "p10-sub24"), Value: store.Value{Data: enc(store.ViewData{Priority: 10, Networks: []string{"198.51.0.0/24"}})}},
		store.EditItem{Key: store.ZoneViewKey(zn, "p20-super16"), Value: store.Value{Data: enc(store.ViewData{Priority: 20, Networks: []string{"198.51.0.0/16"}})}},
	)
	s.setView("nested16.example", "p10-sub24", "www", dns.TypeA, "203.0.113.10")
	s.setView("nested16.example", "p20-super16", "www", dns.TypeA, "203.0.113.20")
	zin, _ := s.ZoneInfo(store.ZoneKey(zn))
	if _, err := s.SetZoneECS(ctx, store.ZoneECSChange{
		Zone: store.ZoneKey(zn), Base: zin.Version, Enabled: true, Author: "admin", Source: store.SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneECS nested16: %v", err)
	}

	// Shorter ECS prefix (/16) falling back to default with /24 view (198.51.100.0/24):
	s.zone("fallback.example", 0)
	s.set("fallback.example", "www", dns.TypeA, "203.0.113.1")
	zf := name(t, "fallback.example.")
	s.commit(
		store.EditItem{Key: store.ZoneViewKey(zf, "sub24"), Value: store.Value{Data: enc(store.ViewData{Priority: 10, Networks: []string{"198.51.100.0/24"}})}},
		store.EditItem{Key: store.ZoneViewKey(zf, "geo"), Value: store.Value{Data: enc(store.ViewData{Priority: 20, Countries: []string{"BR"}})}},
		store.EditItem{Key: store.ZoneViewKey(zf, "v6-56"), Value: store.Value{Data: enc(store.ViewData{Priority: 30, Networks: []string{"2001:db8:aaaa::/56"}})}},
	)
	s.setView("fallback.example", "sub24", "www", dns.TypeA, "203.0.113.2")
	s.setView("fallback.example", "geo", "www", dns.TypeA, "203.0.113.3")
	s.setView("fallback.example", "v6-56", "www", dns.TypeA, "203.0.113.4")
	zif, _ := s.ZoneInfo(store.ZoneKey(zf))
	if _, err := s.SetZoneECS(ctx, store.ZoneECSChange{
		Zone: store.ZoneKey(zf), Base: zif.Version, Enabled: true, Author: "admin", Source: store.SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneECS fallback: %v", err)
	}
	askZone := func(r *Responder, zname string, fam uint16, srcPrefix uint8, ip string) (Reply, dns.ECS) {
		t.Helper()
		opt := (dns.ECS{Family: fam, SourcePrefix: srcPrefix, Addr: netip.MustParseAddr(ip)}).AppendWire(nil)
		q := buildECSQuery(t, "www."+zname, dns.TypeA, false, opt)
		rep := r.Respond(make([]byte, dns.MaxMessageLen), Query{
			Message:   q,
			Source:    netip.MustParseAddr("192.0.2.99"),
			Transport: UDP,
		})
		msg := unpackReply(t, rep.Message)
		gotECS, has, err := msg.EDNS.Options.FirstECS()
		if err != nil || !has {
			t.Fatalf("ECS option missing or malformed: has=%v err=%v", has, err)
		}
		return rep, gotECS
	}
	// Nested P10 (198.51.0.0/24) above P20 (198.51.0.0/16) with ECS 198.51.0.0/16:
	// 198.51.0.0 falls inside P10 (24 <= maxPriv=24), so P10 matches with SCOPE=24 (> SOURCE=16)
	// per RFC 7871 §7.3.1 (task 032).
	rep, gotECS = askZone(resp, "nested16.example.", dns.ECSFamIPv4, 16, "198.51.0.0")
	if rep.View != "p10-sub24" || gotECS.SourcePrefix != 16 || gotECS.ScopePrefix != 24 {
		t.Errorf("ECS /16 on P10(/24)+P20(/16): view=%q src=%d scope=%d, want p10-sub24 src=16 scope=24", rep.View, gotECS.SourcePrefix, gotECS.ScopePrefix)
	}
	if msg := unpackReply(t, rep.Message); replyFirstA(t, &msg) != "203.0.113.10" {
		t.Errorf("ECS /16 on P10(/24)+P20(/16): A=%s, want 203.0.113.10", replyFirstA(t, &msg))
	}
	// ECS 198.51.0.0/24 also matches P10 directly with SCOPE=24.
	rep, gotECS = askZone(resp, "nested16.example.", dns.ECSFamIPv4, 24, "198.51.0.0")
	if rep.View != "p10-sub24" || gotECS.SourcePrefix != 24 || gotECS.ScopePrefix != 24 {
		t.Errorf("ECS /24 on P10(/24)+P20(/16): view=%q src=%d scope=%d, want p10-sub24 src=24 scope=24", rep.View, gotECS.SourcePrefix, gotECS.ScopePrefix)
	}
	// Sibling subnet 198.51.1.0/24 matches P20 with SCOPE=24 (protecting higher-priority P10).
	rep, gotECS = askZone(resp, "nested16.example.", dns.ECSFamIPv4, 24, "198.51.1.0")
	if rep.View != "p20-super16" || gotECS.SourcePrefix != 24 || gotECS.ScopePrefix != 24 {
		t.Errorf("ECS sibling /24 on P10(/24)+P20(/16): view=%q src=%d scope=%d, want p20-super16 src=24 scope=24", rep.View, gotECS.SourcePrefix, gotECS.ScopePrefix)
	}
	// Disjoint fallback for 198.51.0.0/16 against 198.51.100.0/24: differs at bit 18 -> default with SCOPE=18 (> SOURCE=16)!
	rep, gotECS = askZone(resp, "fallback.example.", dns.ECSFamIPv4, 16, "198.51.0.0")
	if rep.View != "" || gotECS.SourcePrefix != 16 || gotECS.ScopePrefix != 18 {
		t.Errorf("ECS /16 fallback vs /24 view: view=%q src=%d scope=%d, want default src=16 scope=18", rep.View, gotECS.SourcePrefix, gotECS.ScopePrefix)
	}
	// GeoIP /16 query against MMDB /24 entry (198.18.0.0/24 -> BR): 24 <= maxPriv ->
	// matches geo with SCOPE=24 (> SOURCE=16) per RFC 7871 §7.3.1 (task 032), avoiding default cache poisoning!
	rep, gotECS = askZone(resp, "fallback.example.", dns.ECSFamIPv4, 16, "198.18.0.0")
	if rep.View != "geo" || gotECS.SourcePrefix != 16 || gotECS.ScopePrefix != 24 {
		t.Errorf("ECS /16 GeoIP vs /24 MMDB: view=%q src=%d scope=%d, want geo src=16 scope=24", rep.View, gotECS.SourcePrefix, gotECS.ScopePrefix)
	}
	if msg := unpackReply(t, rep.Message); replyFirstA(t, &msg) != "203.0.113.3" {
		t.Errorf("ECS /16 GeoIP vs /24 MMDB: A=%s, want 203.0.113.3", replyFirstA(t, &msg))
	}
	// GeoIP /16 query against MMDB /20 entry (198.19.0.0/20 -> BR): 20 <= maxPriv ->
	// matches geo with SCOPE=20 (> SOURCE=16)!
	rep, gotECS = askZone(resp, "fallback.example.", dns.ECSFamIPv4, 16, "198.19.0.0")
	if rep.View != "geo" || gotECS.SourcePrefix != 16 || gotECS.ScopePrefix != 20 {
		t.Errorf("ECS /16 GeoIP vs /20 MMDB: view=%q src=%d scope=%d, want geo src=16 scope=20", rep.View, gotECS.SourcePrefix, gotECS.ScopePrefix)
	}
	// GeoIP /16 query against MMDB /16 entry (203.0.0.0/16 -> BR) matches geo with SCOPE=16.
	rep, gotECS = askZone(resp, "fallback.example.", dns.ECSFamIPv4, 16, "203.0.0.0")
	if rep.View != "geo" || gotECS.SourcePrefix != 16 || gotECS.ScopePrefix != 16 {
		t.Errorf("ECS /16 GeoIP vs /16 MMDB: view=%q src=%d scope=%d, want geo src=16 scope=16", rep.View, gotECS.SourcePrefix, gotECS.ScopePrefix)
	}
	// GeoIP MMDB /25 entry (198.51.200.0/25 -> BR) is narrower than D-0060 maxPriv (/24):
	// /32 truncated to /24 MUST NOT match geo, falling back to default with SCOPE=24.
	rep, gotECS = askZone(resp, "fallback.example.", dns.ECSFamIPv4, 32, "198.51.200.130")
	if rep.View != "" || gotECS.ScopePrefix != 24 {
		t.Errorf("ECS /32 GeoIP vs /25 MMDB (D-0060): view=%q scope=%d, want default scope=24", rep.View, gotECS.ScopePrefix)
	}
	// IPv6 shorter ECS /48 against /56 view (56 <= maxPriv=56): matches v6-56 with SCOPE=56 (> SOURCE=48).
	rep, gotECS = askZone(resp, "fallback.example.", dns.ECSFamIPv6, 48, "2001:db8:aaaa::")
	if rep.View != "v6-56" || gotECS.SourcePrefix != 48 || gotECS.ScopePrefix != 56 {
		t.Errorf("ECS IPv6 /48 vs /56 view: view=%q src=%d scope=%d, want v6-56 src=48 scope=56", rep.View, gotECS.SourcePrefix, gotECS.ScopePrefix)
	}

	// (d) View narrower than D-0060 (/25 IPv4 and /64 IPv6) MUST NOT falsely match truncated /32 or /128 ECS!
	// 198.51.100.130/32 truncates to 198.51.100.0/24; narrow25 (198.51.100.0/25) MUST be skipped so
	// p26-other24 (198.51.100.0/24) wins instead of poisoning .128/25 with narrow25.
	rep, gotECS = ask(dns.ECSFamIPv4, 32, "198.51.100.130")
	if rep.View == "narrow25" {
		t.Fatalf("narrow /25 view falsely matched /32 ECS truncated to /24 (view=%q)", rep.View)
	}
	if rep.View != "p26-other24" || gotECS.ScopePrefix != 24 {
		t.Errorf("/32 ECS with narrow /25 above /24: view=%q scope=%d, want p26-other24 scope=24", rep.View, gotECS.ScopePrefix)
	}
	if rep.ECS.String() != "198.51.100.0/24" {
		t.Errorf("D-0060 privacy truncation violated: Reply.ECS=%q, want 198.51.100.0/24", rep.ECS.String())
	}
	// IPv6 /128 truncated to /56 MUST NOT falsely match /64 view; falls back to default with SCOPE=56.
	rep, gotECS = ask(dns.ECSFamIPv6, 128, "2001:db8:abcd:1234::99")
	if rep.View == "narrow25" {
		t.Fatalf("narrow /64 view falsely matched /128 ECS truncated to /56")
	}
	if rep.View != "" || gotECS.ScopePrefix != 56 {
		t.Errorf("/128 IPv6 ECS vs /64 view: view=%q scope=%d, want default scope=56", rep.View, gotECS.ScopePrefix)
	}
	if rep.ECS.String() != "2001:db8:abcd:1200::/56" {
		t.Errorf("D-0060 IPv6 privacy truncation violated: Reply.ECS=%q, want 2001:db8:abcd:1200::/56", rep.ECS.String())
	}

	// (e) Non-GeoIPPrefix fallback on unmapped IP in country-only zone MUST NOT return SCOPE=0!
	s.zone("countryonly.example", 0)
	s.set("countryonly.example", "www", dns.TypeA, "203.0.113.1")
	zc := name(t, "countryonly.example.")
	s.commit(
		store.EditItem{Key: store.ZoneViewKey(zc, "br"), Value: store.Value{Data: enc(store.ViewData{Priority: 10, Countries: []string{"BR"}})}},
	)
	s.setView("countryonly.example", "br", "www", dns.TypeA, "203.0.113.77")
	zic, _ := s.ZoneInfo(store.ZoneKey(zc))
	if _, err := s.SetZoneECS(ctx, store.ZoneECSChange{
		Zone: store.ZoneKey(zc), Base: zic.Version, Enabled: true, Author: "admin", Source: store.SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneECS countryonly: %v", err)
	}
	respSimple := NewResponderWithOptions(ResponderOptions{
		Source: s.Store,
		GeoIP:  simpleGeoIP{netip.MustParseAddr("203.0.113.0"): "BR"},
		Logger: &logs{},
	})
	// Unmapped IPv4 /16 -> must return SCOPE=24 (NOT 0 and NOT 16!).
	rep, gotECS = askZone(respSimple, "countryonly.example.", dns.ECSFamIPv4, 16, "198.18.0.0")
	if rep.View != "" || gotECS.ScopePrefix != 24 {
		t.Errorf("simpleGeoIP unmapped IPv4 /16: view=%q scope=%d, want default scope=24", rep.View, gotECS.ScopePrefix)
	}
	// Unmapped IPv6 /48 -> must return SCOPE=56 (NOT 0 and NOT 48!).
	rep, gotECS = askZone(respSimple, "countryonly.example.", dns.ECSFamIPv6, 48, "2001:db8:9999::")
	if rep.View != "" || gotECS.ScopePrefix != 56 {
		t.Errorf("simpleGeoIP unmapped IPv6 /48: view=%q scope=%d, want default scope=56", rep.View, gotECS.ScopePrefix)
	}

	// (f) Multiple CIDRs in same view (10.2.0.0/16 and 10.2.3.0/24): shortest eligible prefix (16) maximizes safe scope.
	// Note: 10.2.3.0 differs from P10 (10.1.2.0/24) and P15 (10.1.4.0/24) at bit 15 (2=10 vs 1=01), so higherScope=15 <= 16.
	rep, gotECS = ask(dns.ECSFamIPv4, 24, "10.2.3.5")
	if rep.View != "p40-multi" || gotECS.ScopePrefix != 16 {
		t.Errorf("multi-CIDR same view: view=%q scope=%d, want p40-multi scope=16", rep.View, gotECS.ScopePrefix)
	}
}

func TestAudit032PrivateAfterPublicAnd4In6Views(t *testing.T) {
	ctx := context.Background()
	s := newSigning(t)

	enc := func(vd store.ViewData) []byte {
		b, err := store.EncodeViewData(vd)
		must(t, err)
		return b
	}
	enableECS := func(z dns.Name) {
		t.Helper()
		zi, _ := s.ZoneInfo(store.ZoneKey(z))
		if _, err := s.SetZoneECS(ctx, store.ZoneECSChange{
			Zone: store.ZoneKey(z), Base: zi.Version, Enabled: true, Author: "admin", Source: store.SourceAPI,
		}); err != nil {
			t.Fatalf("SetZoneECS(%s): %v", z, err)
		}
	}

	// Zone 1: Public CIDR (priority 10) above Private (priority 20).
	s.zone("priv-after-cidr.example", 0)
	s.set("priv-after-cidr.example", "www", dns.TypeA, "203.0.113.1")
	z1 := name(t, "priv-after-cidr.example.")
	s.commit(
		store.EditItem{Key: store.ZoneViewKey(z1, "pub-cidr"), Value: store.Value{Data: enc(store.ViewData{Priority: 10, Networks: []string{"198.51.100.0/24"}})}},
		store.EditItem{Key: store.ZoneViewKey(z1, "priv-lan"), Value: store.Value{Data: enc(store.ViewData{Priority: 20, Networks: []string{"192.0.2.0/24"}, Private: true})}},
	)
	s.setView("priv-after-cidr.example", "pub-cidr", "www", dns.TypeA, "203.0.113.10")
	s.setView("priv-after-cidr.example", "priv-lan", "www", dns.TypeA, "192.0.2.50")
	enableECS(z1)

	// Zone 2: Public GeoIP (priority 10) above Private (priority 20).
	s.zone("priv-after-geo.example", 0)
	s.set("priv-after-geo.example", "www", dns.TypeA, "203.0.113.1")
	z2 := name(t, "priv-after-geo.example.")
	s.commit(
		store.EditItem{Key: store.ZoneViewKey(z2, "pub-geo"), Value: store.Value{Data: enc(store.ViewData{Priority: 10, Countries: []string{"BR"}})}},
		store.EditItem{Key: store.ZoneViewKey(z2, "priv-lan"), Value: store.Value{Data: enc(store.ViewData{Priority: 20, Networks: []string{"192.0.2.0/24"}, Private: true})}},
	)
	s.setView("priv-after-geo.example", "pub-geo", "www", dns.TypeA, "203.0.113.15")
	s.setView("priv-after-geo.example", "priv-lan", "www", dns.TypeA, "192.0.2.50")
	enableECS(z2)

	// Zone 3: Private (priority 10, no public view above) above Public CIDR (priority 20).
	s.zone("priv-first.example", 0)
	s.set("priv-first.example", "www", dns.TypeA, "203.0.113.1")
	z3 := name(t, "priv-first.example.")
	s.commit(
		store.EditItem{Key: store.ZoneViewKey(z3, "priv-lan"), Value: store.Value{Data: enc(store.ViewData{Priority: 10, Networks: []string{"192.0.2.0/24"}, Private: true})}},
		store.EditItem{Key: store.ZoneViewKey(z3, "pub-cidr"), Value: store.Value{Data: enc(store.ViewData{Priority: 20, Networks: []string{"198.51.100.0/24"}})}},
	)
	s.setView("priv-first.example", "priv-lan", "www", dns.TypeA, "192.0.2.50")
	s.setView("priv-first.example", "pub-cidr", "www", dns.TypeA, "203.0.113.10")
	enableECS(z3)

	// Zone 4: IPv4-mapped IPv6 CIDR (::ffff:198.51.100.0/120 -> 198.51.100.0/24 and /121 -> /25).
	s.zone("v4in6.example", 0)
	s.set("v4in6.example", "www", dns.TypeA, "203.0.113.1")
	z4 := name(t, "v4in6.example.")
	s.commit(
		store.EditItem{Key: store.ZoneViewKey(z4, "mapped25"), Value: store.Value{Data: enc(store.ViewData{Priority: 5, Networks: []string{"::ffff:198.51.200.0/121"}})}},
		store.EditItem{Key: store.ZoneViewKey(z4, "mapped24"), Value: store.Value{Data: enc(store.ViewData{Priority: 10, Networks: []string{"::ffff:198.51.100.42/120"}})}},
	)
	s.setView("v4in6.example", "mapped25", "www", dns.TypeA, "203.0.113.25")
	s.setView("v4in6.example", "mapped24", "www", dns.TypeA, "203.0.113.46")
	enableECS(z4)

	var mmdb testMMDBBuilder
	mmdb.addCountry("198.19.0.0/20", "BR")
	mmdb.addCountry("198.20.0.0/20", "US")
	geoDB, err := geoip.Parse(mmdb.build())
	must(t, err)

	resp := NewResponderWithOptions(ResponderOptions{
		Source: s.Store,
		GeoIP:  geoDB,
		Logger: &logs{},
	})
	respSimple := NewResponderWithOptions(ResponderOptions{
		Source: s.Store,
		GeoIP:  simpleGeoIP{netip.MustParseAddr("198.19.0.0"): "BR"},
		Logger: &logs{},
	})

	askECS := func(r *Responder, zname, srcIP string, srcPrefix uint8, ecsIP string) (Reply, dns.Message, dns.ECS) {
		t.Helper()
		opt := (dns.ECS{Family: dns.ECSFamIPv4, SourcePrefix: srcPrefix, Addr: netip.MustParseAddr(ecsIP)}).AppendWire(nil)
		q := buildECSQuery(t, "www."+zname, dns.TypeA, false, opt)
		rep := r.Respond(make([]byte, dns.MaxMessageLen), Query{
			Message:   q,
			Source:    netip.MustParseAddr(srcIP),
			Transport: UDP,
		})
		msg := unpackReply(t, rep.Message)
		gotECS, has, err := msg.EDNS.Options.FirstECS()
		if err != nil || !has {
			t.Fatalf("%s: ECS option missing or malformed: has=%v err=%v", zname, has, err)
		}
		return rep, msg, gotECS
	}

	// 1. Public CIDR (P10) + Private (P20):
	// Internal client with ECS 198.51.0.0/16 -> matches priv-lan, SCOPE=18 (distinguishes pub-cidr 198.51.100.0/24, never SCOPE=0).
	rep, msg, gotECS := askECS(resp, "priv-after-cidr.example.", "192.0.2.9", 16, "198.51.0.0")
	if rep.View != "priv-lan" || replyFirstA(t, &msg) != "192.0.2.50" || gotECS.ScopePrefix != 18 {
		t.Errorf("Public CIDR + Private (ECS 198.51.0.0/16): view=%q A=%s scope=%d, want priv-lan 192.0.2.50 scope=18",
			rep.View, replyFirstA(t, &msg), gotECS.ScopePrefix)
	}
	// Internal client with ECS 192.0.2.9/24 -> matches priv-lan, SCOPE=6 (diff between 192 and 198; does NOT leak priv-lan /24!).
	rep, msg, gotECS = askECS(resp, "priv-after-cidr.example.", "192.0.2.9", 24, "192.0.2.9")
	if rep.View != "priv-lan" || replyFirstA(t, &msg) != "192.0.2.50" || gotECS.ScopePrefix != 6 {
		t.Errorf("Public CIDR + Private (ECS 192.0.2.9/24): view=%q A=%s scope=%d, want priv-lan 192.0.2.50 scope=6",
			rep.View, replyFirstA(t, &msg), gotECS.ScopePrefix)
	}
	// Internal client with ECS matching higher-priority pub-cidr -> pub-cidr wins with SCOPE=24.
	rep, msg, gotECS = askECS(resp, "priv-after-cidr.example.", "192.0.2.9", 24, "198.51.100.5")
	if rep.View != "pub-cidr" || replyFirstA(t, &msg) != "203.0.113.10" || gotECS.ScopePrefix != 24 {
		t.Errorf("Public CIDR + Private (matching pub): view=%q A=%s scope=%d, want pub-cidr 203.0.113.10 scope=24",
			rep.View, replyFirstA(t, &msg), gotECS.ScopePrefix)
	}
	// External client trying to spoof priv-lan via ECS 192.0.2.9/24 -> still blocked (default view, SCOPE=6).
	rep, msg, gotECS = askECS(resp, "priv-after-cidr.example.", "203.0.113.99", 24, "192.0.2.9")
	if rep.View != "" || replyFirstA(t, &msg) != "203.0.113.1" || gotECS.ScopePrefix != 6 {
		t.Errorf("External spoof attempt on Public+Private: view=%q A=%s scope=%d, want default 203.0.113.1 scope=6",
			rep.View, replyFirstA(t, &msg), gotECS.ScopePrefix)
	}

	// 2. Public GeoIP (P10) + Private (P20):
	// Internal client with ECS 198.20.0.0/16 (US /20 in MMDB, does not match BR) -> priv-lan with SCOPE=20 (> SOURCE=16, never SCOPE=0!).
	rep, msg, gotECS = askECS(resp, "priv-after-geo.example.", "192.0.2.9", 16, "198.20.0.0")
	if rep.View != "priv-lan" || replyFirstA(t, &msg) != "192.0.2.50" || gotECS.ScopePrefix != 20 {
		t.Errorf("Public GeoIP + Private (MMDB US /20): view=%q A=%s scope=%d, want priv-lan 192.0.2.50 scope=20",
			rep.View, replyFirstA(t, &msg), gotECS.ScopePrefix)
	}
	// Internal client with ECS 198.19.16.0/20 (unmapped sibling of BR /20 in MMDB, tree depth 20) -> priv-lan with SCOPE=20.
	rep, msg, gotECS = askECS(resp, "priv-after-geo.example.", "192.0.2.9", 20, "198.19.16.0")
	if rep.View != "priv-lan" || replyFirstA(t, &msg) != "192.0.2.50" || gotECS.ScopePrefix != 20 {
		t.Errorf("Public GeoIP + Private (MMDB unmapped sibling /20): view=%q A=%s scope=%d, want priv-lan 192.0.2.50 scope=20",
			rep.View, replyFirstA(t, &msg), gotECS.ScopePrefix)
	}
	// Internal client with ECS 198.19.0.0/16 (BR /20 in MMDB) -> higher-priority pub-geo wins with SCOPE=20.
	rep, msg, gotECS = askECS(resp, "priv-after-geo.example.", "192.0.2.9", 16, "198.19.0.0")
	if rep.View != "pub-geo" || replyFirstA(t, &msg) != "203.0.113.15" || gotECS.ScopePrefix != 20 {
		t.Errorf("Public GeoIP + Private (MMDB BR /20): view=%q A=%s scope=%d, want pub-geo 203.0.113.15 scope=20",
			rep.View, replyFirstA(t, &msg), gotECS.ScopePrefix)
	}
	// Same zone with non-GeoIPPrefix provider (simpleGeoIP): unmapped ECS 198.20.0.0/16 -> priv-lan with SCOPE=24 (fallbackBits, never 0).
	rep, msg, gotECS = askECS(respSimple, "priv-after-geo.example.", "192.0.2.9", 16, "198.20.0.0")
	if rep.View != "priv-lan" || replyFirstA(t, &msg) != "192.0.2.50" || gotECS.ScopePrefix != 24 {
		t.Errorf("Public simpleGeoIP + Private: view=%q A=%s scope=%d, want priv-lan 192.0.2.50 scope=24",
			rep.View, replyFirstA(t, &msg), gotECS.ScopePrefix)
	}

	// 3. Private (P10, no public view above) + Public (P20): continues returning SCOPE=0.
	rep, msg, gotECS = askECS(resp, "priv-first.example.", "192.0.2.9", 24, "198.51.100.5")
	if rep.View != "priv-lan" || replyFirstA(t, &msg) != "192.0.2.50" || gotECS.ScopePrefix != 0 {
		t.Errorf("Private-first + Public: view=%q A=%s scope=%d, want priv-lan 192.0.2.50 scope=0",
			rep.View, replyFirstA(t, &msg), gotECS.ScopePrefix)
	}

	// 4. IPv4-mapped IPv6 CIDR (::ffff:198.51.100.42/120 -> 198.51.100.0/24) matches IPv4 clients both without and with ECS.
	// 4a. Plain transport IPv4 query (no ECS) against mapped24 and mapped25.
	qPlain := buildECSQuery(t, "www.v4in6.example.", dns.TypeA, false, nil)
	repPlain := resp.Respond(make([]byte, dns.MaxMessageLen), Query{
		Message:   qPlain,
		Source:    netip.MustParseAddr("198.51.100.77"),
		Transport: UDP,
	})
	msgPlain := unpackReply(t, repPlain.Message)
	if repPlain.View != "mapped24" || replyFirstA(t, &msgPlain) != "203.0.113.46" {
		t.Errorf("4in6 view without ECS: view=%q A=%s, want mapped24 203.0.113.46", repPlain.View, replyFirstA(t, &msgPlain))
	}
	repPlain25 := resp.Respond(make([]byte, dns.MaxMessageLen), Query{
		Message:   qPlain,
		Source:    netip.MustParseAddr("198.51.200.5"),
		Transport: UDP,
	})
	msgPlain25 := unpackReply(t, repPlain25.Message)
	if repPlain25.View != "mapped25" || replyFirstA(t, &msgPlain25) != "203.0.113.25" {
		t.Errorf("4in6 /121->/25 view without ECS: view=%q A=%s, want mapped25 203.0.113.25", repPlain25.View, replyFirstA(t, &msgPlain25))
	}
	// 4b. ECS query against mapped24 (/24) -> matches with SCOPE=24.
	rep, msg, gotECS = askECS(resp, "v4in6.example.", "203.0.113.99", 24, "198.51.100.77")
	if rep.View != "mapped24" || replyFirstA(t, &msg) != "203.0.113.46" || gotECS.ScopePrefix != 24 {
		t.Errorf("4in6 view with ECS /24: view=%q A=%s scope=%d, want mapped24 203.0.113.46 scope=24",
			rep.View, replyFirstA(t, &msg), gotECS.ScopePrefix)
	}
	// 4c. Disjoint ECS /16 against mapped24 -> default with distinguishing SCOPE=18 (proves defaultECSScope sees IPv4 /24).
	rep, msg, gotECS = askECS(resp, "v4in6.example.", "203.0.113.99", 16, "198.51.0.0")
	if rep.View != "" || replyFirstA(t, &msg) != "203.0.113.1" || gotECS.ScopePrefix != 18 {
		t.Errorf("4in6 view disjoint ECS /16: view=%q A=%s scope=%d, want default 203.0.113.1 scope=18",
			rep.View, replyFirstA(t, &msg), gotECS.ScopePrefix)
	}
	// 4d. Mapped /121 (/25 > D-0060 maxPriv /24) MUST NOT match ECS /32 truncated to /24.
	rep, msg, gotECS = askECS(resp, "v4in6.example.", "203.0.113.99", 32, "198.51.200.130")
	if rep.View != "" || replyFirstA(t, &msg) != "203.0.113.1" || gotECS.ScopePrefix != 24 {
		t.Errorf("4in6 /121->/25 view with ECS /32 (D-0060): view=%q A=%s scope=%d, want default 203.0.113.1 scope=24",
			rep.View, replyFirstA(t, &msg), gotECS.ScopePrefix)
	}
}
