package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func f16MustName(tb testing.TB, s string) dns.Name {
	tb.Helper()
	n, err := dns.ParseName(s)
	if err != nil {
		tb.Fatalf("ParseName(%q): %v", s, err)
	}
	return n
}

func buildEDNSQuery(t *testing.T, name string, typ dns.Type, opts []byte) []byte {
	t.Helper()
	var b dns.Builder
	b.Reset(make([]byte, dns.MaxMessageLen), dns.Header{ID: 0x4216, RecursionDesired: true})
	must(t, b.SetEDNS(dns.EDNS{UDPSize: 1232, Options: dns.Options(opts)}))
	must(t, b.AddQuestion(dns.Question{Name: f16MustName(t, name), Type: typ, Class: dns.ClassIN}))
	raw, err := b.Finish()
	must(t, err)
	return slices.Clone(raw)
}

func TestF16EDNSZoneVersion(t *testing.T) {
	r, _ := newResponder(testZones(t))

	// Authoritative answer with empty ZONEVERSION option -> returns (labelCount, 0, soaSerial).
	reqOpt := []byte{0, byte(dns.OptionZoneVersion), 0, 0}
	q := buildEDNSQuery(t, "www.example.", dns.TypeA, reqOpt)
	rep := r.Respond(make([]byte, dns.MaxMessageLen), Query{Message: q, Source: netip.MustParseAddr("192.0.2.10"), Transport: UDP})
	var m dns.Message
	must(t, m.Unpack(rep.Message))
	if m.Header.RCode != dns.RCodeNoError || !m.Header.Authoritative {
		t.Fatalf("unexpected header: %+v", m.Header)
	}
	labels, zvType, verBytes, ok, err := m.EDNS.Options.FirstZoneVersion()
	if err != nil || !ok {
		t.Fatalf("expected ZONEVERSION response option, got ok=%v err=%v", ok, err)
	}
	if labels != 1 || zvType != dns.ZoneVersionTypeSOASerial || len(verBytes) != 4 || binary.BigEndian.Uint32(verBytes) != 7 {
		t.Fatalf("ZONEVERSION got (%d, %d, %x), want (1, 0, 00000007)", labels, zvType, verBytes)
	}

	// Referral (AA=0) must NOT include ZONEVERSION (RFC 9660 §4.2).
	qRef := buildEDNSQuery(t, "host.sub.example.", dns.TypeA, reqOpt)
	repRef := r.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qRef, Source: netip.MustParseAddr("192.0.2.10"), Transport: UDP})
	var mRef dns.Message
	must(t, mRef.Unpack(repRef.Message))
	if mRef.Header.Authoritative {
		t.Fatalf("expected non-authoritative referral")
	}
	if _, _, _, ok, _ := mRef.EDNS.Options.FirstZoneVersion(); ok {
		t.Fatalf("referral must not carry ZONEVERSION")
	}

	// Non-empty ZONEVERSION in query MUST return FORMERR (RFC 9660 §4.1).
	badOpt := []byte{0, byte(dns.OptionZoneVersion), 0, 1, 0x00}
	qBad := buildEDNSQuery(t, "www.example.", dns.TypeA, badOpt)
	repBad := r.Respond(make([]byte, dns.MaxMessageLen), Query{Message: qBad, Source: netip.MustParseAddr("192.0.2.10"), Transport: UDP})
	var mBad dns.Message
	must(t, mBad.Unpack(repBad.Message))
	if mBad.Header.RCode != dns.RCodeFormErr {
		t.Fatalf("non-empty ZONEVERSION query got %s, want FORMERR", mBad.Header.RCode)
	}
}

func TestF16ReportChannelGlobalPerZoneAndReload(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	zname := f16MustName(t, "report.example.")
	soa, _ := dns.ParseRRset(zname, dns.TypeSOA, 3600, []string{"ns1.report.example. hostmaster.report.example. 1 3600 600 86400 300"}, zname)
	ns, _ := dns.ParseRRset(zname, dns.TypeNS, 3600, []string{"ns1.report.example."}, zname)
	a, _ := dns.ParseRRset(f16MustName(t, "www.report.example."), dns.TypeA, 300, []string{"192.0.2.55"}, zname)
	res, err := st.Commit(ctx, store.Edit{
		Author: "test", Source: store.SourceCLI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(zname), Value: store.Value{Data: []byte("{}")}},
			{Key: store.RRsetKey(zname, zname, dns.TypeSOA), Value: store.Value{RRset: &soa}},
			{Key: store.RRsetKey(zname, zname, dns.TypeNS), Value: store.Value{RRset: &ns}},
			{Key: store.RRsetKey(zname, a.Name, dns.TypeA), Value: store.Value{RRset: &a}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	r := NewResponderWithOptions(ResponderOptions{
		Source:        st,
		Logger:        &logs{},
		ReportChannel: "global-agent.example.",
	})

	reqOpt := []byte{0, byte(dns.OptionReportChannel), 0, 0}
	q := buildEDNSQuery(t, "www.report.example.", dns.TypeA, reqOpt)
	askRC := func(query []byte) (string, bool) {
		rep := r.Respond(make([]byte, dns.MaxMessageLen), Query{Message: query, Source: netip.MustParseAddr("192.0.2.10"), Transport: UDP})
		var m dns.Message
		must(t, m.Unpack(rep.Message))
		agent, ok, err := m.EDNS.Options.FirstReportChannel()
		if err != nil {
			t.Fatalf("FirstReportChannel: %v", err)
		}
		return agent.String(), ok
	}

	// 1. Global default active.
	if agent, ok := askRC(q); !ok || agent != "global-agent.example." {
		t.Fatalf("global report channel got (%q, %v), want (global-agent.example., true)", agent, ok)
	}

	// 2. Non-empty Report Channel option in query MUST be ignored (RFC 9567 §4.2).
	nonEmptyOpt := []byte{0, byte(dns.OptionReportChannel), 0, 2, 1, 'a'}
	qNonEmpty := buildEDNSQuery(t, "www.report.example.", dns.TypeA, nonEmptyOpt)
	if agent, ok := askRC(qNonEmpty); ok {
		t.Fatalf("non-empty query Report Channel should be ignored, got %q", agent)
	}

	// 3. Per-zone override to custom agent domain.
	custom := "zone-agent.example."
	res, err = st.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Author: "test", Source: store.SourceCLI, Zone: store.ZoneKey(zname), Base: res.Version,
		SetReportChannel: true, ReportChannel: &custom,
	})
	if err != nil {
		t.Fatal(err)
	}
	if agent, ok := askRC(q); !ok || agent != "zone-agent.example." {
		t.Fatalf("zone override report channel got (%q, %v), want (zone-agent.example., true)", agent, ok)
	}

	// 4. Per-zone explicit disable (empty string "").
	disabled := ""
	res, err = st.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Author: "test", Source: store.SourceCLI, Zone: store.ZoneKey(zname), Base: res.Version,
		SetReportChannel: true, ReportChannel: &disabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	if agent, ok := askRC(q); ok {
		t.Fatalf("explicitly disabled zone report channel still emitted %q", agent)
	}

	// 5. Reset to inherit (nil) and test hot-reload via SetReportChannel.
	_, err = st.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Author: "test", Source: store.SourceCLI, Zone: store.ZoneKey(zname), Base: res.Version,
		SetReportChannel: true, ReportChannel: nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.SetReportChannel("reloaded-agent.example.")
	if agent, ok := askRC(q); !ok || agent != "reloaded-agent.example." {
		t.Fatalf("reloaded report channel got (%q, %v), want (reloaded-agent.example., true)", agent, ok)
	}
	r.SetReportChannel("")
	if agent, ok := askRC(q); ok {
		t.Fatalf("cleared global report channel still emitted %q", agent)
	}
}

func TestF16EDNSPaddingEncryptedOnly(t *testing.T) {
	r, _ := newResponder(testZones(t))
	padOpt := []byte{0, byte(dns.OptionPadding), 0, 4, 0, 0, 0, 0}
	q := buildEDNSQuery(t, "www.example.", dns.TypeA, padOpt)

	for _, tr := range []Transport{DoT, DoH, DoHH3, DoQ} {
		rep := r.Respond(make([]byte, dns.MaxMessageLen), Query{
			Message: q, Source: netip.MustParseAddr("192.0.2.10"), Transport: tr,
		})
		if len(rep.Message) == 0 || len(rep.Message)%dns.PaddingBlockSize != 0 {
			t.Fatalf("%s: response length %d is not a multiple of %d", tr, len(rep.Message), dns.PaddingBlockSize)
		}
		var m dns.Message
		must(t, m.Unpack(rep.Message))
		if !m.HasEDNS || !m.EDNS.Options.HasPadding() {
			t.Fatalf("%s: response missing EDNS padding option", tr)
		}
	}

	for _, tr := range []Transport{UDP, TCP} {
		rep := r.Respond(make([]byte, dns.MaxMessageLen), Query{
			Message: q, Source: netip.MustParseAddr("192.0.2.10"), Transport: tr,
		})
		if len(rep.Message)%dns.PaddingBlockSize == 0 {
			t.Fatalf("%s: unencrypted transport must NOT apply 468-byte padding (len=%d)", tr, len(rep.Message))
		}
		var m dns.Message
		must(t, m.Unpack(rep.Message))
		if m.HasEDNS && m.EDNS.Options.HasPadding() {
			t.Fatalf("%s: unencrypted transport must NOT include EDNS padding option", tr)
		}
	}
}

func TestF16ConfineToZone(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	z1 := f16MustName(t, "alpha.example.")
	z2 := f16MustName(t, "beta.example.")
	soa1, _ := dns.ParseRRset(z1, dns.TypeSOA, 3600, []string{"ns1.alpha.example. hostmaster.alpha.example. 1 3600 600 86400 300"}, z1)
	ns1, _ := dns.ParseRRset(z1, dns.TypeNS, 3600, []string{"ns1.alpha.example."}, z1)
	cname, _ := dns.ParseRRset(f16MustName(t, "link.alpha.example."), dns.TypeCNAME, 300, []string{"www.beta.example."}, z1)
	soa2, _ := dns.ParseRRset(z2, dns.TypeSOA, 3600, []string{"ns1.beta.example. hostmaster.beta.example. 1 3600 600 86400 300"}, z2)
	ns2, _ := dns.ParseRRset(z2, dns.TypeNS, 3600, []string{"ns1.beta.example."}, z2)
	a2, _ := dns.ParseRRset(f16MustName(t, "www.beta.example."), dns.TypeA, 300, []string{"192.0.2.99"}, z2)

	_, err = st.Commit(ctx, store.Edit{
		Author: "test", Source: store.SourceCLI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(z1), Value: store.Value{Data: []byte("{}")}},
			{Key: store.RRsetKey(z1, z1, dns.TypeSOA), Value: store.Value{RRset: &soa1}},
			{Key: store.RRsetKey(z1, z1, dns.TypeNS), Value: store.Value{RRset: &ns1}},
			{Key: store.RRsetKey(z1, cname.Name, dns.TypeCNAME), Value: store.Value{RRset: &cname}},
			{Key: store.ZoneKey(z2), Value: store.Value{Data: []byte("{}")}},
			{Key: store.RRsetKey(z2, z2, dns.TypeSOA), Value: store.Value{RRset: &soa2}},
			{Key: store.RRsetKey(z2, z2, dns.TypeNS), Value: store.Value{RRset: &ns2}},
			{Key: store.RRsetKey(z2, a2.Name, dns.TypeA), Value: store.Value{RRset: &a2}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	r := NewResponderWithOptions(ResponderOptions{Source: st, Logger: &logs{}})
	q := ask("link.alpha.example", dns.TypeA).pack(t)

	// Default confine_to_zone=false.
	rep := r.Respond(make([]byte, dns.MaxMessageLen), Query{Message: q, Source: netip.MustParseAddr("192.0.2.1"), Transport: UDP})
	var m dns.Message
	must(t, m.Unpack(rep.Message))
	if m.Header.RCode != dns.RCodeNoError || m.Len(dns.SectionAnswer) != 1 {
		t.Fatalf("default cross-zone CNAME: rcode=%s answers=%d", m.Header.RCode, m.Len(dns.SectionAnswer))
	}

	// Per-zone confine_to_zone=true.
	trueVal := true
	zInfo, ok := st.ZoneInfo(store.ZoneKey(z1))
	if !ok {
		t.Fatal("zone alpha not found")
	}
	resOpt, err := st.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Author: "test", Source: store.SourceCLI, Zone: store.ZoneKey(z1), Base: zInfo.Version,
		SetConfine: true, ConfineToZone: &trueVal,
	})
	if err != nil {
		t.Fatal(err)
	}
	repConf := r.Respond(make([]byte, dns.MaxMessageLen), Query{Message: q, Source: netip.MustParseAddr("192.0.2.1"), Transport: UDP})
	var mConf dns.Message
	must(t, mConf.Unpack(repConf.Message))
	if mConf.Header.RCode != dns.RCodeNoError || mConf.Len(dns.SectionAnswer) != 1 {
		t.Fatalf("confined cross-zone CNAME: rcode=%s answers=%d", mConf.Header.RCode, mConf.Len(dns.SectionAnswer))
	}

	// Reset override and toggle global confine_to_zone via SetConfineToZone.
	_, err = st.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Author: "test", Source: store.SourceCLI, Zone: store.ZoneKey(z1), Base: resOpt.Version,
		SetConfine: true, ConfineToZone: nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.SetConfineToZone(true)
	if !r.confineToZone.Load() {
		t.Fatal("expected global confineToZone=true after SetConfineToZone")
	}
	r.SetConfineToZone(false)
}

func TestF16SemanticRRLWaterTortureAndLogTransitions(t *testing.T) {
	if got := classifyReply(dns.TypeA, &dns.Result{Kind: dns.NoName}, dns.RCodeNXDomain); got != rrlNXDomain || got.String() != "nxdomain" {
		t.Fatalf("nxdomain: %v %q", got, got.String())
	}
	if got := classifyReply(dns.TypeA, nil, dns.RCodeRefused); got != rrlError || got.String() != "error" {
		t.Fatalf("error: %v %q", got, got.String())
	}
	if got := classifyReply(dns.TypeA, &dns.Result{Kind: dns.Referral}, dns.RCodeNoError); got != rrlReferral || got.String() != "referral" {
		t.Fatalf("referral: %v %q", got, got.String())
	}
	if got := classifyReply(dns.TypeANY, &dns.Result{Kind: dns.Found}, dns.RCodeNoError); got != rrlAny || got.String() != "any" {
		t.Fatalf("any: %v %q", got, got.String())
	}
	if got := classifyReply(dns.TypeRRSIG, &dns.Result{Kind: dns.Found}, dns.RCodeNoError); got != rrlRRSIG || got.String() != "rrsig" {
		t.Fatalf("rrsig: %v %q", got, got.String())
	}
	if got := classifyReply(dns.TypeA, &dns.Result{Kind: dns.Found, Wildcard: true}, dns.RCodeNoError); got != rrlWildcard || got.String() != "wildcard" {
		t.Fatalf("wildcard: %v %q", got, got.String())
	}
	if got := classifyReply(dns.TypeMX, &dns.Result{Kind: dns.NoData}, dns.RCodeNoError); got != rrlNoData || got.String() != "nodata" {
		t.Fatalf("nodata: %v %q", got, got.String())
	}
	if got := classifyReply(dns.TypeDNSKEY, &dns.Result{Kind: dns.Found}, dns.RCodeNoError); got != rrlDNSKEY || got.String() != "dnskey" {
		t.Fatalf("dnskey: %v %q", got, got.String())
	}
	if got := classifyReply(dns.TypeA, &dns.Result{Kind: dns.Found}, dns.RCodeNoError); got != rrlPositive || got.String() != "positive" {
		t.Fatalf("positive: %v %q", got, got.String())
	}

	now := time.Unix(1_800_000_000, 0)
	out := &logs{}
	lim := newLimiterWithLogger(5, 0, nil, func() time.Time { return now }, out)
	zones := testZones(t).Zones()
	z := zones.Find(f16MustName(t, "example."), dns.TypeSOA)
	src := netip.MustParseAddr("198.51.100.42")

	var passed, throttled int
	for i := range 20 {
		rep := Reply{
			Zone:     z,
			Name:     f16MustName(t, fmt.Sprintf("rand-%d.example.", i)),
			RCode:    dns.RCodeNXDomain,
			category: rrlNXDomain,
		}
		if lim.check(src, &rep) == pass {
			passed++
		} else {
			throttled++
		}
	}
	if passed != 5 || throttled != 15 {
		t.Fatalf("water torture: passed=%d throttled=%d, want 5/15", passed, throttled)
	}
	out.mu.Lock()
	blockLines := len(out.lines)
	firstLine := ""
	if blockLines > 0 {
		firstLine = out.lines[0]
	}
	out.mu.Unlock()
	if blockLines != 1 || !strings.Contains(firstLine, "DNS response rate limit block") || !strings.Contains(firstLine, "nxdomain") {
		t.Fatalf("expected exactly 1 block transition log, got %d: %q", blockLines, firstLine)
	}

	now = now.Add(2 * time.Second)
	rep := Reply{Zone: z, Name: f16MustName(t, "rand-after.example."), RCode: dns.RCodeNXDomain, category: rrlNXDomain}
	if v := lim.check(src, &rep); v != pass {
		t.Fatalf("after recovery expected pass, got %v", v)
	}
	out.mu.Lock()
	totalLines := len(out.lines)
	secondLine := ""
	if totalLines > 1 {
		secondLine = out.lines[1]
	}
	out.mu.Unlock()
	if totalLines != 2 || !strings.Contains(secondLine, "DNS response rate limit unblock") {
		t.Fatalf("expected 1 block + 1 unblock log, got %d: %q", totalLines, secondLine)
	}
}

func TestF16RRLTransitionLogRateLimit(t *testing.T) {
	zones := testZones(t).Zones()
	z := zones.Find(f16MustName(t, "example."), dns.TypeSOA)

	triggerBlock := func(lim *limiter, src netip.Addr, qname dns.Name) {
		rep := Reply{
			Zone:     z,
			Name:     qname,
			RCode:    dns.RCodeNXDomain,
			category: rrlNXDomain,
		}
		// Equal limit = 5/s: 6 checks trigger exactly one block transition for this /24.
		for range 6 {
			lim.check(src, &rep)
		}
	}

	net24 := func(idx int) netip.Addr {
		return netip.AddrFrom4([4]byte{10, byte((idx >> 8) & 0xff), byte(idx & 0xff), 1})
	}

	t.Run("500 distinct /24 networks capped at burst 16 with not_logged after clock advance", func(t *testing.T) {
		clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		out := &logs{}
		lim := newLimiterWithLogger(5, 0, nil, clock.now, out)
		qname := f16MustName(t, "water-torture-flood.example.")

		// 500 distinct /24 networks enter blocked state in the same second.
		for i := range 500 {
			triggerBlock(lim, net24(i), qname)
		}

		out.mu.Lock()
		lines := slices.Clone(out.lines)
		out.mu.Unlock()
		if len(lines) != rrlTransitionLogBurst {
			t.Fatalf("500 /24 flood emitted %d lines, want %d", len(lines), rrlTransitionLogBurst)
		}
		for i, line := range lines {
			if !strings.Contains(line, "DNS response rate limit block") {
				t.Fatalf("line %d missing block message: %q", i, line)
			}
			if strings.Contains(line, "not_logged=") {
				t.Fatalf("burst line %d unexpectedly carried not_logged: %q", i, line)
			}
		}
		if got := lim.logSup.Load(); got != 500-rrlTransitionLogBurst {
			t.Fatalf("logSup after 500 /24 flood = %d, want %d", got, 500-rrlTransitionLogBurst)
		}

		// Backward clock step must not grant extra tokens or stall subsequent refills.
		clock.add(-5 * time.Second)
		for i := 500; i < 510; i++ {
			triggerBlock(lim, net24(i), qname)
		}
		out.mu.Lock()
		afterBack := len(out.lines)
		out.mu.Unlock()
		if afterBack != rrlTransitionLogBurst {
			t.Fatalf("backward clock jump emitted lines: got %d, want %d", afterBack, rrlTransitionLogBurst)
		}
		if got := lim.logSup.Load(); got != 510-rrlTransitionLogBurst {
			t.Fatalf("logSup after backward clock step = %d, want %d", got, 510-rrlTransitionLogBurst)
		}

		// Advancing clock by 1 second refills exactly 2 tokens (rate = 2/s).
		clock.add(time.Second)
		for i := 510; i < 530; i++ {
			triggerBlock(lim, net24(i), qname)
		}
		out.mu.Lock()
		lines = slices.Clone(out.lines)
		out.mu.Unlock()
		wantAfter1s := rrlTransitionLogBurst + rrlTransitionLogRate
		if len(lines) != wantAfter1s {
			t.Fatalf("after +1s refill emitted %d lines, want %d", len(lines), wantAfter1s)
		}
		wantSup := fmt.Sprintf("not_logged=%v", log.Int64("not_logged", 510-rrlTransitionLogBurst))
		if !strings.Contains(lines[rrlTransitionLogBurst], wantSup) {
			t.Fatalf("first refilled line missing %q: %q", wantSup, lines[rrlTransitionLogBurst])
		}
		if strings.Contains(lines[rrlTransitionLogBurst+1], "not_logged=") {
			t.Fatalf("second refilled line unexpectedly carried not_logged: %q", lines[rrlTransitionLogBurst+1])
		}
		if got := lim.logSup.Load(); got != 20-rrlTransitionLogRate {
			t.Fatalf("logSup after +1s burst = %d, want %d", got, 20-rrlTransitionLogRate)
		}

		// Full refill after +10s caps credit at burst = 16 and reports pending suppressed count.
		clock.add(10 * time.Second)
		for i := 530; i < 555; i++ {
			triggerBlock(lim, net24(i), qname)
		}
		out.mu.Lock()
		lines = slices.Clone(out.lines)
		out.mu.Unlock()
		wantAfterFull := wantAfter1s + rrlTransitionLogBurst
		if len(lines) != wantAfterFull {
			t.Fatalf("after full refill emitted %d lines, want %d", len(lines), wantAfterFull)
		}
		wantRefillSup := fmt.Sprintf("not_logged=%v", log.Int64("not_logged", 18))
		if !strings.Contains(lines[wantAfter1s], wantRefillSup) {
			t.Fatalf("post-refill line missing %q: %q", wantRefillSup, lines[wantAfter1s])
		}
		if got := lim.logSup.Load(); got != 25-rrlTransitionLogBurst {
			t.Fatalf("logSup after full refill burst = %d, want %d", got, 25-rrlTransitionLogBurst)
		}
	})

	t.Run("concurrent workers are race-free and conserve suppressed count", func(t *testing.T) {
		ctx := t.Context()
		clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		var logBuf syncBuffer
		logger, err := log.New(log.Options{
			Server:  "ns-rrl-conc",
			Service: []log.Destination{log.DestStdout},
			Stdout:  &logBuf,
			Now:     clock.now,
		})
		if err != nil {
			t.Fatalf("log.New: %v", err)
		}
		defer func() { _ = logger.Shutdown(ctx) }()

		lim := newLimiterWithLogger(5, 20, nil, clock.now, logger)
		qname := f16MustName(t, "concurrent-rrl.example.")

		const workers = 8
		const perWorker = 64
		var wg sync.WaitGroup
		for w := range workers {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				base := worker * perWorker
				for i := range perWorker {
					src := net24(base + i)
					if i%2 == 0 {
						triggerBlock(lim, src, qname)
					} else {
						rep := Reply{Zone: z, Name: qname, RCode: dns.RCodeNXDomain, category: rrlNXDomain}
						for range 6 {
							pc, ok := lim.preAllow(src)
							if ok {
								lim.checkPreCharged(src, &rep, pc)
							}
						}
					}
				}
			}(w)
		}
		wg.Wait()

		const totalFirstWave = workers * perWorker
		if gotSup := lim.logSup.Load(); gotSup != totalFirstWave-rrlTransitionLogBurst {
			t.Fatalf("concurrent wave 1 logSup = %d, want %d", gotSup, totalFirstWave-rrlTransitionLogBurst)
		}

		// Second concurrent wave after +1s refills 2 tokens and reports all suppressed transitions.
		clock.add(time.Second)
		const perWorkerWave2 = 8
		for w := range workers {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				base := totalFirstWave + worker*perWorkerWave2
				for i := range perWorkerWave2 {
					triggerBlock(lim, net24(base+i), qname)
				}
			}(w)
		}
		wg.Wait()

		if err := logger.Shutdown(ctx); err != nil {
			t.Fatalf("logger.Shutdown: %v", err)
		}

		type jsonRec struct {
			Msg       string `json:"msg"`
			NotLogged int64  `json:"not_logged"`
		}
		var lineCount int
		var reportedSup int64
		for line := range strings.SplitSeq(strings.TrimSpace(logBuf.String()), "\n") {
			if line == "" {
				continue
			}
			var rec jsonRec
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatalf("invalid JSON line %q: %v", line, err)
			}
			if rec.Msg != "DNS response rate limit block" {
				t.Fatalf("unexpected log msg %q", rec.Msg)
			}
			lineCount++
			reportedSup += rec.NotLogged
		}
		wantTotalLines := rrlTransitionLogBurst + rrlTransitionLogRate
		if lineCount != wantTotalLines {
			t.Fatalf("concurrent wave 2 total lines = %d, want %d", lineCount, wantTotalLines)
		}

		const totalTransitions = totalFirstWave + workers*perWorkerWave2
		wantSupTotal := int64(totalTransitions - wantTotalLines)
		if gotSupTotal := reportedSup + lim.logSup.Load(); gotSupTotal != wantSupTotal {
			t.Fatalf("conserved suppressed count = %d (reported=%d + pending=%d), want %d",
				gotSupTotal, reportedSup, lim.logSup.Load(), wantSupTotal)
		}
	})

	t.Run("fileSink preserves TypeSecurity records under RRL transition flood", func(t *testing.T) {
		ctx := t.Context()
		logDir := t.TempDir()
		clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}

		// MaxSize 64 KiB (segment size ~6.4 KiB): without global rate limiting, 500 RRL transition
		// lines (~260 B each = ~130 KiB) would rotate service.log >20 times and delete the rotated
		// file holding the TypeSecurity record (D-0053). With burst=16 and rate=2/s, total output
		// stays ~4.8 KiB (< segment size), so service.log is neither rotated nor pruned.
		logger, err := log.New(log.Options{
			Server:  "ns-rrl-040",
			Service: []log.Destination{log.DestFile},
			File: log.FileOptions{
				Dir:     logDir,
				MaxSize: 64 << 10,
			},
			Now: clock.now,
		})
		if err != nil {
			t.Fatalf("log.New: %v", err)
		}
		defer func() { _ = logger.Shutdown(ctx) }()

		logger.Log(log.TypeSecurity, log.LevelWarn, "login failed",
			log.String("user", "audit-admin-040"),
			log.String("reason", "invalid credentials"),
		)

		lim := newLimiterWithLogger(5, 0, nil, clock.now, logger)
		qname := f16MustName(t, "long-subdomain-for-flood-size-regression.example.")
		for i := range 500 {
			triggerBlock(lim, net24(i), qname)
		}
		clock.add(time.Second)
		for i := 500; i < 550; i++ {
			triggerBlock(lim, net24(i), qname)
		}

		if err := logger.Shutdown(ctx); err != nil {
			t.Fatalf("logger.Shutdown: %v", err)
		}
		for _, ds := range logger.Stats().Destinations {
			if ds.Failed != 0 || ds.Dropped != 0 {
				t.Fatalf("unexpected log destination loss: %+v", ds)
			}
		}

		entries, err := os.ReadDir(logDir)
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "service-") && strings.HasSuffix(e.Name(), ".log") {
				t.Fatalf("RRL transition flood unexpectedly rotated service.log into %s", e.Name())
			}
		}

		raw, err := os.ReadFile(filepath.Join(logDir, "service.log"))
		if err != nil {
			t.Fatalf("ReadFile(service.log): %v", err)
		}
		type diskRec struct {
			Type      string `json:"type"`
			Level     string `json:"level"`
			Msg       string `json:"msg"`
			User      string `json:"user"`
			Reason    string `json:"reason"`
			Action    string `json:"action"`
			NotLogged int64  `json:"not_logged"`
		}
		var secFound bool
		var rrlCount int
		var sawNotLogged int64
		for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
			if line == "" {
				continue
			}
			var rec diskRec
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatalf("invalid JSON in service.log (%q): %v", line, err)
			}
			if rec.Type == "security" && rec.Msg == "login failed" && rec.User == "audit-admin-040" && rec.Reason == "invalid credentials" {
				secFound = true
			}
			if rec.Type == "service" && rec.Msg == "DNS response rate limit block" && rec.Action == "block" {
				rrlCount++
				if rec.NotLogged > 0 {
					sawNotLogged += rec.NotLogged
				}
			}
		}
		if !secFound {
			t.Fatalf("TypeSecurity record was lost from service.log:\n%s", string(raw))
		}
		wantRRL := rrlTransitionLogBurst + rrlTransitionLogRate
		if rrlCount != wantRRL {
			t.Fatalf("RRL block log count in service.log = %d, want %d", rrlCount, wantRRL)
		}
		if wantNotLogged := int64(500 - rrlTransitionLogBurst); sawNotLogged != wantNotLogged {
			t.Fatalf("not_logged recorded in service.log = %d, want %d", sawNotLogged, wantNotLogged)
		}
	})
}

type mockBatchConn struct {
	mu       sync.Mutex
	batches  [][]mockBatchPkt
	readErr  error
	writeErr bool
	sent     [][]byte
	onRead   func(ms []udpBatchMsg)
	onWrite  func(ms []udpBatchMsg)
	done     chan struct{}
}

type mockBatchPkt struct {
	addr    netip.AddrPort
	payload []byte
	oob     []byte
}

func (m *mockBatchConn) ReadBatch(ms []udpBatchMsg) (int, error) {
	m.mu.Lock()
	if m.readErr != nil {
		err := m.readErr
		m.readErr = nil
		m.mu.Unlock()
		return 0, err
	}
	if len(m.batches) == 0 {
		m.mu.Unlock()
		<-m.done
		return 0, net.ErrClosed
	}
	batch := m.batches[0]
	m.batches = m.batches[1:]
	m.mu.Unlock()

	n := min(len(batch), len(ms))
	if m.onRead != nil {
		m.onRead(ms)
	}
	for i := range n {
		p := batch[i]
		ms[i].Addr = p.addr
		ms[i].N = copy(ms[i].Payload, p.payload)
		ms[i].NN = copy(ms[i].OOB, p.oob)
	}
	return n, nil
}

func (m *mockBatchConn) WriteBatch(ms []udpBatchMsg) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.onWrite != nil {
		m.onWrite(ms)
	}
	if m.writeErr {
		m.writeErr = false
		return 0, errors.New("simulated sendmmsg failure")
	}
	for i := range ms {
		m.sent = append(m.sent, slices.Clone(ms[i].Payload[:ms[i].N]))
	}
	return len(ms), nil
}

func TestF16UDPBatchLoopAndSwapDrop(t *testing.T) {
	xs := []int{10, 20, 30, 40}
	xs = swapDrop(xs, 1)
	if !slices.Equal(xs, []int{10, 40, 30}) {
		t.Fatalf("swapDrop got %v, want [10 40 30]", xs)
	}
	xs = swapDrop(xs, 2)
	if !slices.Equal(xs, []int{10, 40}) {
		t.Fatalf("swapDrop tail got %v, want [10 40]", xs)
	}

	r, _ := newResponder(testZones(t))
	tun := testTuning()
	// Equal limit = 1 triggers both truncate and drop paths inside runUDPBatchLoop.
	l := &Listener{
		handler:      r.Respond,
		log:          &logs{},
		limiter:      newLimiter(1, 0, nil, tun.now),
		closing:      make(chan struct{}),
		tuning:       tun,
		udpBatchSize: 8,
	}
	good1 := withID(ask("www.example", dns.TypeA).pack(t), 101)
	good2 := withID(ask("www.example", dns.TypeA).pack(t), 202)
	good3 := withID(ask("www.example", dns.TypeA).pack(t), 303)
	oversize := make([]byte, MaxUDPSize+1)
	binary.BigEndian.PutUint16(oversize[0:2], 404)
	garbage := []byte{1, 2, 3}
	addr := netip.MustParseAddrPort("127.0.0.1:53000")

	var batchCapErr error
	mc := &mockBatchConn{
		readErr:  errors.New("transient read error"),
		writeErr: true,
		batches: [][]mockBatchPkt{{
			{addr: netip.AddrPort{}, payload: good1}, // invalid addr -> swapDrop
			{addr: addr, payload: good1},             // pass (1st)
			{addr: addr, payload: garbage},           // dropped -> swapDrop
			{addr: addr, payload: good2},             // RRL truncate (2nd)
			{addr: addr, payload: good3},             // RRL drop (3rd) -> swapDrop
			{addr: addr, payload: oversize},          // >MaxUDPSize -> FORMERR
		}},
		onWrite: func(ms []udpBatchMsg) {
			if batchCapErr != nil {
				return
			}
			for i := range ms {
				if cap(ms[i].Payload) > MaxUDPSize {
					batchCapErr = fmt.Errorf("reply[%d] cap=%d exceeds MaxUDPSize=%d", i, cap(ms[i].Payload), MaxUDPSize)
					return
				}
			}
		},
		done: make(chan struct{}),
	}
	doneLoop := make(chan struct{})
	go func() {
		defer close(doneLoop)
		l.runUDPBatchLoop(nil, mc, l.newTally(UDP), 0)
	}()

	eventually(t, "batch replies written", func() bool {
		mc.mu.Lock()
		defer mc.mu.Unlock()
		return len(mc.sent) >= 2
	})
	close(l.closing)
	close(mc.done)
	<-doneLoop

	if batchCapErr != nil {
		t.Fatal(batchCapErr)
	}
	if len(mc.sent) < 2 {
		t.Fatalf("expected >= 2 batch replies after writeErr skip, got %d", len(mc.sent))
	}
}

func presignFromSignedZone(t *testing.T, signed *dns.Zone) *dns.Zone {
	t.Helper()
	sz, ok := signed.Attached().(*dnssec.Zone)
	if !ok || sz == nil {
		t.Fatalf("expected *dnssec.Zone attachment, got %T", signed.Attached())
	}
	var sets []dns.RRset
	for i := range signed.NumSets() {
		s := signed.Set(i)
		sets = append(sets, s)
		if n := sz.NumSignatures(i); n > 0 {
			sigs := make([][]byte, 0, n)
			for k := range n {
				sigs = append(sigs, sz.AppendSignature(nil, i, k))
			}
			rrsig, err := dns.NewRRset(s.Name, dns.TypeRRSIG, s.TTL, sigs)
			must(t, err)
			sets = append(sets, rrsig)
		}
	}
	for i := range sz.NumLinks() {
		pos := signed.NumSets() + i
		linkName := sz.LinkName(pos)
		linkType := sz.LinkType(pos)
		linkTTL := sz.LinkTTL(pos)
		linkSet, err := dns.NewRRset(linkName, linkType, linkTTL, [][]byte{sz.AppendLinkData(nil, pos)})
		must(t, err)
		sets = append(sets, linkSet)
		if n := sz.NumSignatures(pos); n > 0 {
			sigs := make([][]byte, 0, n)
			for k := range n {
				sigs = append(sigs, sz.AppendSignature(nil, pos, k))
			}
			rrsig, err := dns.NewRRset(linkName, dns.TypeRRSIG, linkTTL, sigs)
			must(t, err)
			sets = append(sets, rrsig)
		}
	}
	built := dnssec.BuildPresigned(signed.Name(), sets)
	if _, ok := built.Attached().(*dnssec.PresignedZone); !ok {
		t.Fatalf("expected *dnssec.PresignedZone attachment, got %T", built.Attached())
	}
	return built
}

func TestF16UDPBatchAddSignaturesSlabIsolation(t *testing.T) {
	origin := f16MustName(t, "example.")
	soa, err := dns.ParseRRset(origin, dns.TypeSOA, 3600, []string{"ns1.example. hostmaster.example. 1 3600 600 86400 300"}, origin)
	must(t, err)
	ns, err := dns.ParseRRset(origin, dns.TypeNS, 3600, []string{"ns1.example."}, origin)
	must(t, err)
	ns1A, err := dns.ParseRRset(f16MustName(t, "ns1.example."), dns.TypeA, 3600, []string{"192.0.2.1"}, origin)
	must(t, err)
	www, err := dns.ParseRRset(f16MustName(t, "www.example."), dns.TypeA, 300, []string{"192.0.2.55"}, origin)
	must(t, err)
	// Five TXT records sized so a UDP DO=0 response with EDNS(1232) reaches ~1210 bytes:
	// Header(12) + Q(pad.example. TXT = 17) + 4*(13+250) + (13+105) = 1199 bytes + OPT(11) = 1210 bytes.
	// With DO=1, AddSignatures enters AppendSignature at b.pos = 1211 with b.free() = 10 bytes,
	// forcing a 91-byte P-256 RRSIG to overflow the free space and truncate cleanly.
	padTexts := []string{
		strings.Repeat("a", 250),
		strings.Repeat("b", 250),
		strings.Repeat("c", 250),
		strings.Repeat("d", 250),
		strings.Repeat("e", 105),
	}
	pad, err := dns.ParseRRset(f16MustName(t, "pad.example."), dns.TypeTXT, 300, padTexts, origin)
	must(t, err)
	base, problems := dns.NewZone(origin, []dns.RRset{soa, ns, ns1A, www, pad})
	if len(problems) != 0 {
		t.Fatalf("NewZone problems: %v", problems)
	}

	key := testKey(t, 17)
	signed := sign(t, base, dnssec.NSEC3, key)
	presigned := presignFromSignedZone(t, signed)

	for _, tc := range []struct {
		name string
		zone *dns.Zone
	}{
		{name: "signed_zone", zone: signed},
		{name: "presigned_zone", zone: presigned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := newResponder(zonesOf(tc.zone))

			// Verify the query lands right in the AddSignatures truncation window:
			// fits without DO=1, truncates inside AddSignatures with DO=1.
			qNoDO := ask("pad.example", dns.TypeTXT)
			qNoDO.edns = &dns.EDNS{UDPSize: MaxUDPSize, DO: false}
			repNoDO := r.Respond(make([]byte, MaxUDPSize), Query{
				Message:   qNoDO.pack(t),
				Source:    netip.MustParseAddr("198.51.100.20"),
				Transport: UDP,
			})
			var mNoDO dns.Message
			must(t, mNoDO.Unpack(repNoDO.Message))
			if mNoDO.Header.Truncated || mNoDO.Header.RCode != dns.RCodeNoError || mNoDO.Len(dns.SectionAnswer) != 5 {
				t.Fatalf("DO=0 baseline: TC=%v rcode=%s answers=%d len=%d",
					mNoDO.Header.Truncated, mNoDO.Header.RCode, mNoDO.Len(dns.SectionAnswer), len(repNoDO.Message))
			}
			if len(repNoDO.Message) < 1190 || len(repNoDO.Message) > MaxUDPSize-11 {
				t.Fatalf("DO=0 baseline len=%d outside expected truncation window [1190, %d]", len(repNoDO.Message), MaxUDPSize-11)
			}

			// Verify direct Responder.Respond on a 2-index slab slice never writes past len(buf)
			// (nor past 512 bytes for non-EDNS UDP queries).
			const sentinel = byte(0xAA)
			slab := bytes.Repeat([]byte{sentinel}, 2*MaxUDPSize)
			qTruncWire := withID(askDO("pad.example", dns.TypeTXT, MaxUDPSize).pack(t), 0x2222)
			repDirect := r.Respond(slab[:MaxUDPSize], Query{
				Message:   qTruncWire,
				Source:    netip.MustParseAddr("198.51.100.20"),
				Transport: UDP,
			})
			var mDirect dns.Message
			must(t, mDirect.Unpack(repDirect.Message))
			if !mDirect.Header.Truncated || mDirect.Header.RCode != dns.RCodeNoError {
				t.Fatalf("DO=1 direct reply: TC=%v rcode=%s, want TC=true NOERROR", mDirect.Header.Truncated, mDirect.Header.RCode)
			}
			if cap(repDirect.Message) != MaxUDPSize {
				t.Fatalf("direct reply cap=%d, want %d", cap(repDirect.Message), MaxUDPSize)
			}
			for i, b := range slab[MaxUDPSize:] {
				if b != sentinel {
					t.Fatalf("direct Respond corrupted slab[%d]: got 0x%02x, want 0x%02x", MaxUDPSize+i, b, sentinel)
				}
			}

			nonEDNSSlab := bytes.Repeat([]byte{sentinel}, MaxUDPSize)
			repPlain := r.Respond(nonEDNSSlab[:MaxUDPSize], Query{
				Message:   ask("pad.example", dns.TypeTXT).pack(t),
				Source:    netip.MustParseAddr("198.51.100.20"),
				Transport: UDP,
			})
			if cap(repPlain.Message) != dns.MinUDPSize {
				t.Fatalf("non-EDNS UDP reply cap=%d, want %d", cap(repPlain.Message), dns.MinUDPSize)
			}
			for i, b := range nonEDNSSlab[dns.MinUDPSize:] {
				if b != sentinel {
					t.Fatalf("non-EDNS Respond wrote past 512 B at offset %d: got 0x%02x", dns.MinUDPSize+i, b)
				}
			}

			// Exercise runUDPBatchLoop with swapDrop permuting slots so slot[1].ansBuf sits
			// immediately before slot[0].ansBuf inside ansFlat:
			// Batch 1 (n=3, drop index 0): slots [S0, S1, S2, S3] -> [S2, S1, S0, S3].
			// Batch 2 (n=2):
			//   index 0 uses S2 (ansFlat[2*1232:3*1232]) for legitimate client 0 (www.example. A)
			//   index 1 uses S1 (ansFlat[1*1232:2*1232]) for truncating DNSSEC query (pad.example. TXT DO=1)
			tun := testTuning()
			l := &Listener{
				handler:      r.Respond,
				log:          &logs{},
				limiter:      newLimiter(0, 0, nil, tun.now),
				closing:      make(chan struct{}),
				tuning:       tun,
				udpBatchSize: 4,
			}

			qWarm := withID(ask("www.example", dns.TypeA).pack(t), 0x0001)
			qNeighbor := withID(ask("www.example", dns.TypeA).pack(t), 0x1111)
			client0 := netip.MustParseAddrPort("198.51.100.10:40001")
			client1 := netip.MustParseAddrPort("198.51.100.20:40002")

			var capErr error
			mc := &mockBatchConn{
				batches: [][]mockBatchPkt{
					{
						{addr: netip.AddrPort{}, payload: qWarm}, // dropped at i=0 -> swapDrop permutes slots to [S2, S1, S0, S3]
						{addr: client0, payload: qWarm},
						{addr: client1, payload: qWarm},
					},
					{
						{addr: client0, payload: qNeighbor},  // slot S2: innocent neighbor answer
						{addr: client1, payload: qTruncWire}, // slot S1: immediately before S2 in ansFlat, truncates in AddSignatures
					},
				},
				onRead: func(ms []udpBatchMsg) {
					for i := range ms {
						if cap(ms[i].Payload) != len(ms[i].Payload) {
							capErr = fmt.Errorf("rxBuf[%d] cap=%d != len=%d", i, cap(ms[i].Payload), len(ms[i].Payload))
							return
						}
						if cap(ms[i].OOB) != len(ms[i].OOB) {
							capErr = fmt.Errorf("oobBuf[%d] cap=%d != len=%d", i, cap(ms[i].OOB), len(ms[i].OOB))
							return
						}
					}
				},
				onWrite: func(ms []udpBatchMsg) {
					if capErr != nil {
						return
					}
					for i := range ms {
						if cap(ms[i].Payload) > MaxUDPSize {
							capErr = fmt.Errorf("write reply[%d] cap=%d exceeds MaxUDPSize=%d", i, cap(ms[i].Payload), MaxUDPSize)
							return
						}
					}
				},
				done: make(chan struct{}),
			}

			doneLoop := make(chan struct{})
			go func() {
				defer close(doneLoop)
				l.runUDPBatchLoop(nil, mc, l.newTally(UDP), 4)
			}()

			eventually(t, "both UDP batches written", func() bool {
				mc.mu.Lock()
				defer mc.mu.Unlock()
				return len(mc.sent) >= 4
			})
			close(l.closing)
			close(mc.done)
			<-doneLoop

			if capErr != nil {
				t.Fatal(capErr)
			}
			mc.mu.Lock()
			sent := slices.Clone(mc.sent)
			mc.mu.Unlock()
			if len(sent) != 4 {
				t.Fatalf("sent %d replies, want 4", len(sent))
			}

			// Batch 2, reply 0: innocent client 0's answer in S2 must be completely intact.
			var gotNeighbor dns.Message
			if err := gotNeighbor.Unpack(sent[2]); err != nil {
				t.Fatalf("neighbor reply corrupted (Unpack failed): %v", err)
			}
			if gotNeighbor.Header.ID != 0x1111 || !gotNeighbor.Header.Response || !gotNeighbor.Header.Authoritative ||
				gotNeighbor.Header.Truncated || gotNeighbor.Header.RCode != dns.RCodeNoError {
				t.Fatalf("neighbor reply header corrupted: %+v", gotNeighbor.Header)
			}
			if !gotNeighbor.HasQuestion || !gotNeighbor.Question.Name.Equal(f16MustName(t, "www.example.")) || gotNeighbor.Question.Type != dns.TypeA {
				t.Fatalf("neighbor reply question corrupted: has=%v %+v", gotNeighbor.HasQuestion, gotNeighbor.Question)
			}
			if gotNeighbor.Len(dns.SectionAnswer) != 1 {
				t.Fatalf("neighbor reply answer count = %d, want 1", gotNeighbor.Len(dns.SectionAnswer))
			}
			for rec := range gotNeighbor.Records(dns.SectionAnswer) {
				if rec.Type != dns.TypeA || !rec.Name.Equal(f16MustName(t, "www.example.")) ||
					!bytes.Equal(rec.Data, []byte{192, 0, 2, 55}) {
					t.Fatalf("neighbor reply answer RR corrupted: %+v", rec)
				}
			}

			// Batch 2, reply 1: client 1's reply in S1 must be cleanly truncated (TC=1).
			var gotTrunc dns.Message
			if err := gotTrunc.Unpack(sent[3]); err != nil {
				t.Fatalf("truncated reply Unpack failed: %v", err)
			}
			if gotTrunc.Header.ID != 0x2222 || !gotTrunc.Header.Response || !gotTrunc.Header.Authoritative ||
				!gotTrunc.Header.Truncated || gotTrunc.Header.RCode != dns.RCodeNoError {
				t.Fatalf("truncated reply header mismatch: %+v", gotTrunc.Header)
			}
			if !gotTrunc.HasEDNS || !gotTrunc.EDNS.DO || gotTrunc.Len(dns.SectionAnswer) != 0 {
				t.Fatalf("truncated reply body mismatch: edns=%v do=%v answers=%d",
					gotTrunc.HasEDNS, gotTrunc.EDNS.DO, gotTrunc.Len(dns.SectionAnswer))
			}
		})
	}
}

func TestF16SocketHardeningOptions(t *testing.T) {
	opts := socketOptions{
		reusePort:   true,
		ipFreebind:  true,
		udpRcvBuf:   1 << 20,
		udpSndBuf:   1 << 20,
		tcpFastOpen: true,
	}
	for _, ap := range []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddrPort("[::1]:0")} {
		u, err := openUDPWithOpts(t.Context(), ap, opts)
		if err != nil {
			t.Fatalf("openUDPWithOpts(%s): %v", ap, err)
		}
		_ = u.Close()
		ln, err := openTCPWithOpts(t.Context(), ap, patience, opts)
		if err != nil {
			t.Fatalf("openTCPWithOpts(%s): %v", ap, err)
		}
		_ = ln.Close()
	}
}

func TestF16TCPOverloadTimeoutAndSlowAccept(t *testing.T) {
	tun := defaultTuning()
	tun.conns = 4
	tun.perSource = 10
	tun.idle = 10 * time.Second
	tun.overloadIdle = 500 * time.Millisecond
	tbl := newConnTable(tun)

	if got := tbl.effectiveIdle(); got != 10*time.Second {
		t.Fatalf("0/4 conns effectiveIdle=%v, want 10s", got)
	}
	cs := make([]*conn, 3)
	for i := range cs {
		cs[i] = &conn{source: netip.MustParseAddr("192.0.2.1")}
		added, _ := tbl.add(cs[i])
		if !added {
			t.Fatalf("add conn %d failed", i)
		}
	}
	if got := tbl.effectiveIdle(); got != 500*time.Millisecond {
		t.Fatalf("3/4 conns effectiveIdle=%v, want 500ms", got)
	}
	tbl.remove(cs[2])
	if got := tbl.effectiveIdle(); got != 10*time.Second {
		t.Fatalf("2/4 conns effectiveIdle=%v, want 10s", got)
	}

	full := func() (*net.TCPConn, error) { return nil, os.NewSyscallError("accept", syscall.EMFILE) }
	s := &script{results: []func() (*net.TCPConn, error){full, full}}
	p := &pauses{last: func() bool { return s.calls >= len(s.results) }}
	tunSlow := testTuning()
	tunSlow.slowAccept = 50 * time.Millisecond
	tunSlow.sleep = p.sleep
	l := &Listener{log: &logs{}, conns: newConnTable(tunSlow), closing: make(chan struct{}), tuning: tunSlow}
	l.accept(s, nil)
	if !slices.Equal(p.made, []int64{50, 100}) {
		t.Fatalf("slowAccept pauses = %v ms, want [50 100]", p.made)
	}
}

func TestF16SOATimerBoundsJitterAndIXFRNegativeCache(t *testing.T) {
	if got := clampSOASeconds(10, 0, 0, 60, 3600); got != 60 {
		t.Fatalf("clamp min: %v", got)
	}
	if got := clampSOASeconds(99999, 0, 0, 60, 3600); got != 3600 {
		t.Fatalf("clamp max: %v", got)
	}
	if got := clampSOASeconds(300, 0, 0, 60, 3600); got != 300 {
		t.Fatalf("clamp mid: %v", got)
	}
	if got := clampSOASeconds(300, 500, 2000, 60, 3600); got != 500 {
		t.Fatalf("zone min override: %v", got)
	}
	base := 1000 * time.Second
	for range 50 {
		j := applySOAJitter(base, nil)
		if j < 900*time.Second || j > 1000*time.Second {
			t.Fatalf("jitter %v out of [900s, 1000s]", j)
		}
	}

	now := time.Unix(1_800_000_000, 0)
	tm := NewTransferManager(TransferOptions{
		IXFRFallbackTTL: 2 * time.Hour,
		Now:             func() time.Time { return now },
	})
	zone := f16MustName(t, "sec.example.")
	ep := store.PrimaryEndpoint{Address: "192.0.2.10", Port: 53, Transport: "tcp"}

	if tm.isIXFRFallbackCached(zone, ep, now) {
		t.Fatal("fresh zone should not be in IXFR negative cache")
	}
	tm.recordIXFRAXFRFallback(zone, ep, now)
	if tm.isIXFRFallbackCached(zone, ep, now) {
		t.Fatal("1 fallback should not cache yet")
	}
	tm.recordIXFRAXFRFallback(zone, ep, now)
	if !tm.isIXFRFallbackCached(zone, ep, now) {
		t.Fatal("2 consecutive fallbacks must activate IXFR negative cache")
	}
	if tm.isIXFRFallbackCached(zone, ep, now.Add(2*time.Hour+time.Second)) {
		t.Fatal("negative cache entry should expire after TTL")
	}
	if !isIXFRRefusalErr(xfrRCodeError{rcode: dns.RCodeNotImp}) || !isIXFRRefusalErr(xfrRCodeError{rcode: dns.RCodeRefused}) || isIXFRRefusalErr(errors.New("other")) {
		t.Fatal("expected NOTIMP/REFUSED xfrRCodeError to be recognized as IXFR refusal")
	}
	tm.recordIXFRNegativeCache(zone, ep, now)
	if !tm.IXFRFallbackCached(zone, ep) {
		t.Fatal("explicit negative cache entry should be active")
	}
	tm.recordIXFRSuccess(zone, ep)
	if tm.IXFRFallbackCached(zone, ep) {
		t.Fatal("recordIXFRSuccess should clear negative cache")
	}
	// Test SOA jitter with deterministic extremes (0.0 -> 90%, 1.0 -> 100%, negative/zero).
	if got := applySOAJitter(100*time.Second, func() float64 { return 0.0 }); got != 90*time.Second {
		t.Fatalf("jitter 0.0: %v", got)
	}
	if got := applySOAJitter(100*time.Second, func() float64 { return 0.5 }); got != 95*time.Second {
		t.Fatalf("jitter 0.5: %v", got)
	}
	if got := applySOAJitter(100*time.Second, func() float64 { return 1.0 }); got < 99*time.Second || got > 100*time.Second {
		t.Fatalf("jitter 1.0: %v", got)
	}
	if got := applySOAJitter(0, nil); got != 0 {
		t.Fatalf("jitter 0: %v", got)
	}
}

func TestF16XoTPipeliningMultiplexing(t *testing.T) {
	ctx := t.Context()
	primary := startF15Node(t, nil, nil)
	secondary := startF15Node(t, nil, nil)

	for _, zn := range []string{"xot1.example.", "xot2.example."} {
		zname := f16MustName(t, zn)
		zd := store.ZoneData{
			Kind: store.ZoneKindPrimary,
			Transfer: &store.ZoneTransferConfig{
				AllowTransfer: []store.TransferACLRule{{
					CIDRs:      []string{"127.0.0.0/8"},
					Transports: []string{"xot"},
				}},
			},
		}
		soa, _ := dns.ParseRRset(zname, dns.TypeSOA, 3600, []string{"ns1." + zn + " hostmaster." + zn + " 10 3600 600 86400 300"}, zname)
		ns, _ := dns.ParseRRset(zname, dns.TypeNS, 3600, []string{"ns1." + zn}, zname)
		a, _ := dns.ParseRRset(f16MustName(t, "www."+zn), dns.TypeA, 300, []string{"192.0.2.77"}, zname)
		_, err := primary.store.Commit(ctx, store.Edit{
			Author: "test", Source: store.SourceCLI,
			Items: []store.EditItem{
				{Key: store.ZoneKey(zname), Value: store.Value{Data: store.EncodeZoneData(zd)}},
				{Key: store.RRsetKey(zname, zname, dns.TypeSOA), Value: store.Value{RRset: &soa}},
				{Key: store.RRsetKey(zname, zname, dns.TypeNS), Value: store.Value{RRset: &ns}},
				{Key: store.RRsetKey(zname, a.Name, dns.TypeA), Value: store.Value{RRset: &a}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	ep := store.PrimaryEndpoint{
		Address:    primary.dotAddr.Addr().String(),
		Port:       int(primary.dotAddr.Port()),
		Transport:  "dot",
		SNI:        "localhost",
		CertSHA256: primary.certPin,
	}
	for _, zn := range []string{"xot1.example.", "xot2.example."} {
		zname := f16MustName(t, zn)
		zd := store.ZoneData{
			Kind:     store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{Primaries: []store.PrimaryEndpoint{ep}},
		}
		_, err := secondary.store.Commit(ctx, store.Edit{
			Author: "test", Source: store.SourceCLI,
			Items: []store.EditItem{{Key: store.ZoneKey(zname), Value: store.Value{Data: store.EncodeZoneData(zd)}}},
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	if err := secondary.tm.ResyncNow(ctx, f16MustName(t, "xot1.example.")); err != nil {
		t.Fatalf("first XoT sync failed: %v", err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, zn := range []string{"xot1.example.", "xot2.example."} {
		wg.Add(1)
		go func(idx int, name string) {
			defer wg.Done()
			errs[idx] = secondary.tm.ResyncNow(ctx, f16MustName(t, name))
		}(i, zn)
	}
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("concurrent XoT sync %d failed: %v", i, e)
		}
	}
	if dialed := secondary.tm.xotPool.dialed.Load(); dialed != 1 {
		t.Fatalf("XoT pool dialed %d TLS connections, want 1 (multiplexed)", dialed)
	}
	if reused := secondary.tm.xotPool.reused.Load(); reused < 2 {
		t.Fatalf("XoT pool reused %d exchanges, want >= 2", reused)
	}
	for _, zn := range []string{"xot1.example.", "xot2.example."} {
		rep := secondary.responder.Respond(make([]byte, dns.MaxMessageLen), Query{
			Message: ask("www."+strings.TrimSuffix(zn, "."), dns.TypeA).pack(t), Source: netip.MustParseAddr("192.0.2.5"), Transport: UDP,
		})
		var m dns.Message
		must(t, m.Unpack(rep.Message))
		if m.Header.RCode != dns.RCodeNoError || m.Len(dns.SectionAnswer) != 1 {
			t.Fatalf("secondary %s answer: rcode=%s answers=%d", zn, m.Header.RCode, m.Len(dns.SectionAnswer))
		}
	}

	// Exercise XoT pool edge cases: short request, DNS ID collision fallback, canceled nextFrame, closed pool.
	if _, err := secondary.tm.xotPool.startExchange(ctx, ep.Address, ep.Port, ep.SNI, ep.CertSHA256, []byte{1, 2}); err == nil {
		t.Fatal("expected error for short XoT request")
	}
	reqWire := withID(ask("www.xot1.example", dns.TypeA).pack(t), 0x1234)
	ex1, err := secondary.tm.xotPool.startExchange(ctx, ep.Address, ep.Port, ep.SNI, ep.CertSHA256, reqWire)
	if err != nil {
		t.Fatalf("ex1: %v", err)
	}
	// Sending a second request with the same DNS ID while ex1 is still registered triggers idBusy -> dedicated conn.
	ex2, err := secondary.tm.xotPool.startExchange(ctx, ep.Address, ep.Port, ep.SNI, ep.CertSHA256, reqWire)
	if err != nil {
		t.Fatalf("ex2 (id collision): %v", err)
	}
	if !ex2.ownConn {
		t.Fatal("expected dedicated ownConn on DNS ID collision")
	}
	if _, err := ex1.nextFrame(ctx); err != nil {
		t.Fatalf("ex1.nextFrame: %v", err)
	}
	if _, err := ex2.nextFrame(ctx); err != nil {
		t.Fatalf("ex2.nextFrame: %v", err)
	}
	canceledCtx, cancelFn := context.WithCancel(ctx)
	cancelFn()
	if _, err := ex1.nextFrame(canceledCtx); err == nil {
		t.Fatal("expected error on canceled nextFrame")
	}
	ex1.close()
	ex2.close()
}

func TestF16CoverageEdgeCases(t *testing.T) {
	// 1. TransferManager SOA timer helpers + makeIXFRNegKey defaults.
	tm := NewTransferManager(TransferOptions{
		MinRefresh: 60 * time.Second,
		MaxRefresh: 3600 * time.Second,
		MinRetry:   30 * time.Second,
		MaxRetry:   600 * time.Second,
		MinExpire:  1800 * time.Second,
		MaxExpire:  86400 * time.Second,
	})
	cfg := &store.ZoneTransferConfig{MinRefresh: 120, MaxRefresh: 600, MinRetry: 45, MaxRetry: 300, MinExpire: 3600, MaxExpire: 7200}
	if d := tm.computeRefreshDelay(10, cfg); d < 108*time.Second || d > 120*time.Second {
		t.Fatalf("computeRefreshDelay min: %v", d)
	}
	if d := tm.computeRetryDelay(10, cfg); d < 40*time.Second || d > 45*time.Second {
		t.Fatalf("computeRetryDelay min: %v", d)
	}
	if d := tm.computeExpireDuration(999999, cfg); d != 7200*time.Second {
		t.Fatalf("computeExpireDuration max: %v", d)
	}
	kTCP := makeIXFRNegKey(f16MustName(t, "a.example."), store.PrimaryEndpoint{Address: "192.0.2.1"})
	kDoT := makeIXFRNegKey(f16MustName(t, "a.example."), store.PrimaryEndpoint{Address: "192.0.2.1", Transport: "dot"})
	if kTCP.primary != "192.0.2.1:53/tcp" || kDoT.primary != "192.0.2.1:853/dot" {
		t.Fatalf("unexpected neg keys: %+v %+v", kTCP, kDoT)
	}

	// 2. XoT pool closed error, dead connection shutdown waking nextFrame, and dial error.
	pool := newXoTConnPool(tm)
	_, err := pool.startExchange(t.Context(), "127.0.0.1", 1, "localhost", "", withID(ask("www.example", dns.TypeA).pack(t), 1))
	if err == nil {
		t.Fatal("expected dial error on closed port 1")
	}
	c1, c2 := net.Pipe()
	mc := &xotMuxConn{pool: pool, conn: c1, pending: make(map[uint16]*xotPending), done: make(chan struct{})}
	go mc.readLoop()
	exch, _, err := mc.send(0x5555, withID(ask("www.example", dns.TypeA).pack(t), 0x5555))
	if err == nil {
		_ = c2.Close()
		if _, ferr := exch.nextFrame(t.Context()); ferr == nil {
			t.Fatal("expected EOF after peer close")
		}
		exch.close()
	} else {
		_ = c2.Close()
	}
	mc.shutdown(errors.New("gone"))
	if _, _, err := mc.send(0x5556, withID(ask("www.example", dns.TypeA).pack(t), 0x5556)); err == nil {
		t.Fatal("expected error sending on dead xotMuxConn")
	}
	pool.closeAll()
	if _, err := pool.startExchange(t.Context(), "127.0.0.1", 853, "localhost", "", withID(ask("www.example", dns.TypeA).pack(t), 2)); err == nil {
		t.Fatal("expected error after pool.closeAll")
	}

	// 3. Listener with F16 options (ReusePort, UDPBatchSize, TCPOverloadTimeout) + SetProxyProtocol.
	r, _ := newResponder(testZones(t))
	l := startAt(t, Options{
		Address:            "127.0.0.1:0",
		Handler:            r.Respond,
		ReusePort:          true,
		UDPBatchSize:       16,
		UDPRcvBuf:          1 << 20,
		UDPSndBuf:          1 << 20,
		TCPFastOpen:        true,
		TCPOverloadTimeout: 400 * time.Millisecond,
	}, testTuning())
	l.SetProxyProtocol([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")})
	if !l.isProxyTrusted(netip.MustParseAddr("198.51.100.7")) || l.isProxyTrusted(netip.MustParseAddr("192.0.2.7")) {
		t.Fatal("unexpected SetProxyProtocol matching")
	}
	l.SetProxyProtocol(nil)
	if l.isProxyTrusted(netip.MustParseAddr("198.51.100.7")) {
		t.Fatal("expected proxy trust cleared")
	}
	udp := dial(t, l, "udp")
	if got := show(t, udp.ask(ask("www.example", dns.TypeA).pack(t))); !strings.HasPrefix(got, "NOERROR AA") {
		t.Fatalf("UDP query with F16 options: %s", got)
	}
	tcp := dial(t, l, "tcp")
	tcp.wantOpen("TCP query with F16 options")

	// 4. Exercise runUDPBatchLoop with DNS UPDATE + PROXY Protocol invalid packet + WriteBatch partial error.
	updMsg := make([]byte, headerLen)
	binary.BigEndian.PutUint16(updMsg[0:2], 707)
	updMsg[2] = byte(dns.OpcodeUpdate) << 3
	lBatch := &Listener{
		handler:      r.Respond,
		log:          &logs{},
		limiter:      newLimiter(0, 0, nil, testTuning().now),
		closing:      make(chan struct{}),
		tuning:       testTuning(),
		udpBatchSize: 8,
	}
	lBatch.SetProxyProtocol([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	addr := netip.MustParseAddrPort("127.0.0.1:53001")
	mc2 := &mockBatchConn{
		batches: [][]mockBatchPkt{{
			{addr: addr, payload: []byte("not-a-proxy-header")}, // fails parseProxyDatagram -> swapDrop
		}},
		done: make(chan struct{}),
	}
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		lBatch.runUDPBatchLoop(nil, mc2, lBatch.newTally(UDP), 4)
	}()
	// Wait briefly for the batch to be consumed, then close.
	time.Sleep(10 * time.Millisecond)
	close(lBatch.closing)
	close(mc2.done)
	<-done2

	lBatch2 := &Listener{
		handler:      r.Respond,
		log:          &logs{},
		limiter:      newLimiter(0, 0, nil, testTuning().now),
		closing:      make(chan struct{}),
		tuning:       testTuning(),
		udpBatchSize: 4,
	}
	mc3 := &mockBatchConn{
		batches: [][]mockBatchPkt{{
			{addr: addr, payload: updMsg}, // UPDATE without queue -> bare SERVFAIL reply
		}},
		done: make(chan struct{}),
	}
	done3 := make(chan struct{})
	go func() {
		defer close(done3)
		lBatch2.runUDPBatchLoop(nil, mc3, lBatch2.newTally(UDP), 4)
	}()
	eventually(t, "UPDATE fallback reply sent", func() bool {
		mc3.mu.Lock()
		defer mc3.mu.Unlock()
		return len(mc3.sent) == 1
	})
	close(lBatch2.closing)
	close(mc3.done)
	<-done3
}

func TestAudit076ReportChannelMaxLengthAndUDP512QuestionBudget(t *testing.T) {
	// Max-length RFC 9567 report-channel domain (255 B wire -> 259 B EDNS option).
	longAgentStr := strings.Repeat("a", 63) + "." +
		strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." +
		strings.Repeat("d", 61) + "."
	longAgent := f16MustName(t, longAgentStr)

	r, _ := newResponder(testZones(t))
	r.SetReportChannel(longAgentStr)

	// 1. 1232 B UDP query with ZONEVERSION + REPORT-CHANNEL + max-length report_channel must succeed without panic/SERVFAIL.
	reqOpt := []byte{0, byte(dns.OptionZoneVersion), 0, 0, 0, byte(dns.OptionReportChannel), 0, 0}
	qwire := buildEDNSQuery(t, "www.example.", dns.TypeA, reqOpt)
	var abuf [1232]byte
	rep := r.Respond(abuf[:], Query{Message: qwire, Source: netip.MustParseAddr("192.0.2.10"), Transport: UDP})
	if rep.RCode != dns.RCodeNoError {
		t.Fatalf("1232 B report_channel RCode = %v, want NOERROR", rep.RCode)
	}
	var resp dns.Message
	if err := resp.Unpack(rep.Message); err != nil {
		t.Fatalf("unpack response: %v", err)
	}
	if !resp.HasQuestion || !resp.HasEDNS {
		t.Fatalf("expected Question and EDNS OPT in response, got HasQuestion=%v HasEDNS=%v", resp.HasQuestion, resp.HasEDNS)
	}
	gotAgent, ok, err := resp.EDNS.Options.FirstReportChannel()
	if err != nil || !ok || !gotAgent.Equal(longAgent) {
		t.Fatalf("report_channel = (%v, %v, %v), want %v", gotAgent, ok, err, longAgent)
	}

	// 2. 512 B UDP query with near-max 255 B QNAME + max-length report_channel must NOT fail
	// AddQuestion with ErrNoSpace -> bare(SERVFAIL): Question and OPT stay intact and oversized
	// optional EDNS options are omitted gracefully.
	longQNameStr := strings.Repeat("x", 63) + "." +
		strings.Repeat("y", 63) + "." +
		strings.Repeat("z", 63) + "." +
		strings.Repeat("w", 52) + ".example."
	var qb dns.Builder
	qb.Reset(make([]byte, 512), dns.Header{ID: 0x5678, RecursionDesired: true})
	must(t, qb.SetEDNS(dns.EDNS{UDPSize: 512, Options: dns.Options(reqOpt)}))
	must(t, qb.AddQuestion(dns.Question{Name: f16MustName(t, longQNameStr), Type: dns.TypeA, Class: dns.ClassIN}))
	qwire512, err := qb.Finish()
	must(t, err)
	var abuf512 [512]byte
	rep512 := r.Respond(abuf512[:], Query{Message: qwire512, Source: netip.MustParseAddr("192.0.2.10"), Transport: UDP})
	if rep512.RCode == dns.RCodeServFail {
		t.Fatalf("512 B UDP long QNAME + long report_channel returned SERVFAIL")
	}
	var resp512 dns.Message
	if err := resp512.Unpack(rep512.Message); err != nil {
		t.Fatalf("unpack 512 B response: %v", err)
	}
	if !resp512.HasQuestion || !resp512.HasEDNS {
		t.Fatalf("512 B response missing Question or EDNS OPT: HasQuestion=%v HasEDNS=%v", resp512.HasQuestion, resp512.HasEDNS)
	}
}

func TestAudit077EDNSExpireNotClampedUpByMinExpire(t *testing.T) {
	tm := &TransferManager{
		minExpireSec: 3600, // default transfer.min_expire: 1h
		maxExpireSec: 7200,
	}
	// Primary (no upstream EDNS EXPIRE): SOA.Expire below min_expire is clamped up to 1h.
	if got := tm.computeEffectiveExpireDuration(60, 0, false, nil); got != 3600*time.Second {
		t.Fatalf("primary low SOA expire = %v, want 3600s", got)
	}
	// Cascading secondary (upstream EDNS EXPIRE = 300s < min_expire 3600s): must honor 300s!
	if got := tm.computeEffectiveExpireDuration(86400, 300, true, nil); got != 300*time.Second {
		t.Fatalf("upstream EDNS EXPIRE 300s = %v, want 300s (must not clamp up to min_expire)", got)
	}
	// Upstream EDNS EXPIRE = 0s: expires immediately (RFC 7314 §7.3.2).
	if got := tm.computeEffectiveExpireDuration(86400, 0, true, nil); got != 0 {
		t.Fatalf("upstream EDNS EXPIRE 0s = %v, want 0s", got)
	}
	// Upstream EDNS EXPIRE above max_expire is still bounded by clamped SOA max_expire (7200s).
	if got := tm.computeEffectiveExpireDuration(86400, 999999, true, nil); got != 7200*time.Second {
		t.Fatalf("upstream EDNS EXPIRE > max_expire = %v, want 7200s", got)
	}
}

func TestAudit078IXFRBuildRejectsOrTruncatesStaleSnapshotRace(t *testing.T) {
	zname := f16MustName(t, "example.")
	mkSOA := func(serial uint32) dns.RRset {
		rr, err := dns.ParseRRset(zname, dns.TypeSOA, 300, []string{
			fmt.Sprintf("ns1.example. hostmaster.example. %d 300 60 3600 60", serial),
		}, zname)
		must(t, err)
		return rr
	}
	mkA := func(ip byte) dns.RRset {
		rr, err := dns.ParseRRset(f16MustName(t, "a.example."), dns.TypeA, 60, []string{
			fmt.Sprintf("192.0.2.%d", ip),
		}, zname)
		must(t, err)
		return rr
	}
	nsSet, err := dns.ParseRRset(zname, dns.TypeNS, 300, []string{"ns1.example."}, zname)
	must(t, err)
	nsGlue, err := dns.ParseRRset(f16MustName(t, "ns1.example."), dns.TypeA, 300, []string{"192.0.2.1"}, zname)
	must(t, err)
	soa10 := mkSOA(10)
	soa11 := mkSOA(11)
	soa12 := mkSOA(12)
	z11, probs := dns.NewZone(zname, []dns.RRset{soa11, nsSet, nsGlue, mkA(11)})
	if len(probs) > 0 {
		t.Fatalf("NewZone problems: %v", probs)
	}
	curSOA11, _, ok := zoneSOARecord(z11)
	if !ok {
		t.Fatal("missing SOA")
	}

	// Simulated race: ServedSnapshot is still at serial 11 while Store.IXFRDiffs already returned
	// diffs through serial 12 ([10->11, 11->12]). buildIXFRRecords must truncate cleanly at 11.
	diffsRace := []store.IXFRDiff{
		{FromSerial: 10, ToSerial: 11, Removed: []dns.RRset{soa10, mkA(10)}, Added: []dns.RRset{soa11, mkA(11)}},
		{FromSerial: 11, ToSerial: 12, Removed: []dns.RRset{soa11, mkA(11)}, Added: []dns.RRset{soa12, mkA(12)}},
	}
	recs, ok := buildIXFRRecords(z11, curSOA11, diffsRace)
	if !ok {
		t.Fatal("expected buildIXFRRecords to truncate cleanly at curSOA serial 11")
	}
	for i, rec := range recs {
		if rec.Type == dns.TypeSOA {
			s, err := dns.ReadSOA(rec.Data)
			must(t, err)
			if s.Serial == 12 {
				t.Fatalf("IXFR stream leaked future serial 12 at record %d", i)
			}
		}
	}

	// If diffs do not reach curSOA serial at all (e.g. only 9->10 for curSOA 11), must fail -> AXFR fallback.
	diffsShort := []store.IXFRDiff{
		{FromSerial: 9, ToSerial: 10, Removed: []dns.RRset{mkSOA(9)}, Added: []dns.RRset{soa10}},
	}
	if _, ok := buildIXFRRecords(z11, curSOA11, diffsShort); ok {
		t.Fatal("expected buildIXFRRecords to reject diff chain that does not reach curSOA serial 11")
	}
}

func BenchmarkF16SemanticRRL(b *testing.B) {
	now := time.Unix(1_800_000_000, 0)
	lim := newLimiter(20, 200, nil, func() time.Time { return now })
	z := testZones(b).Zones().Find(f16MustName(b, "example."), dns.TypeSOA)
	src := netip.MustParseAddr("198.51.100.99")
	rep := Reply{Zone: z, Name: f16MustName(b, "rand.example."), RCode: dns.RCodeNXDomain, category: rrlNXDomain}
	b.ReportAllocs()
	for b.Loop() {
		lim.check(src, &rep)
	}
}

func BenchmarkF16SwapDrop(b *testing.B) {
	buf := make([]int, 64)
	b.ReportAllocs()
	for b.Loop() {
		s := buf
		for len(s) > 0 {
			s = swapDrop(s, len(s)/2)
		}
	}
}
