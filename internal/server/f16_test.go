package server

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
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

type mockBatchConn struct {
	mu       sync.Mutex
	batches  [][]mockBatchPkt
	readErr  error
	writeErr bool
	sent     [][]byte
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

	if len(mc.sent) < 2 {
		t.Fatalf("expected >= 2 batch replies after writeErr skip, got %d", len(mc.sent))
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
	mc := &xotMuxConn{pool: pool, conn: c1, pending: make(map[uint16]chan []byte), done: make(chan struct{})}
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
