package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
	"github.com/patrickbrandao/udns-server/internal/geoip"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// --- Minimal pure-Go MMDB v2 builder for real GeoIP tests (D-0024) ---

type testMMDBBuilder struct {
	nodes   []testMMDBNode
	data    []byte
	entries []testMMDBEntry
}

type testMMDBNode struct {
	left, right uint32
}

type testMMDBEntry struct {
	prefix     netip.Prefix
	dataOffset uint32
}

const (
	mmdbEmptySentinel = ^uint32(0)
	mmdbDataBit       = uint32(1) << 31
	mmdbDataSepSize   = 16
)

var mmdbMetadataMarker = []byte{0xab, 0xcd, 0xef, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'}

func (b *testMMDBBuilder) addCountry(cidr, iso string) {
	p := netip.MustParsePrefix(cidr)
	off := uint32(len(b.data)) //nolint:gosec // G115: small test MMDB data section
	b.data = append(b.data, mmdbEncMap([][2][]byte{
		{mmdbEncString("country"), mmdbEncMap([][2][]byte{
			{mmdbEncString("iso_code"), mmdbEncString(iso)},
		})},
	})...)
	b.entries = append(b.entries, testMMDBEntry{prefix: p, dataOffset: off})
}

func (b *testMMDBBuilder) insert(bits []byte, bitLen int, dataOffset uint32) {
	if len(b.nodes) == 0 {
		b.nodes = append(b.nodes, testMMDBNode{left: mmdbEmptySentinel, right: mmdbEmptySentinel})
	}
	nodeIdx := uint32(0)
	for i := range bitLen {
		bit := (bits[i/8] >> uint(7-(i%8))) & 1
		last := i == bitLen-1
		cur := b.nodes[nodeIdx].left
		if bit != 0 {
			cur = b.nodes[nodeIdx].right
		}
		if last {
			if bit == 0 {
				b.nodes[nodeIdx].left = mmdbDataBit | dataOffset
			} else {
				b.nodes[nodeIdx].right = mmdbDataBit | dataOffset
			}
			return
		}
		if cur == mmdbEmptySentinel || (cur&mmdbDataBit) != 0 {
			nextIdx := uint32(len(b.nodes)) //nolint:gosec // G115: small test MMDB tree
			b.nodes = append(b.nodes, testMMDBNode{left: cur, right: cur})
			if bit == 0 {
				b.nodes[nodeIdx].left = nextIdx
			} else {
				b.nodes[nodeIdx].right = nextIdx
			}
			nodeIdx = nextIdx
			continue
		}
		nodeIdx = cur
	}
}

func (b *testMMDBBuilder) build() []byte {
	b.nodes = []testMMDBNode{{left: mmdbEmptySentinel, right: mmdbEmptySentinel}}
	for _, e := range b.entries {
		addr := e.prefix.Addr()
		if addr.Is4() {
			var buf [16]byte
			a4 := addr.As4()
			copy(buf[12:], a4[:])
			b.insert(buf[:], 96+e.prefix.Bits(), e.dataOffset)
		} else {
			a6 := addr.As16()
			b.insert(a6[:], e.prefix.Bits(), e.dataOffset)
		}
	}
	nodeCount := uint32(len(b.nodes)) //nolint:gosec // G115: small test MMDB tree
	resolve := func(v uint32) uint32 {
		if v == mmdbEmptySentinel {
			return nodeCount
		}
		if (v & mmdbDataBit) != 0 {
			return nodeCount + mmdbDataSepSize + (v &^ mmdbDataBit)
		}
		return v
	}
	var out []byte
	for _, n := range b.nodes {
		l, r := resolve(n.left), resolve(n.right)
		out = append(out,
			byte((l>>16)&0xFF), byte((l>>8)&0xFF), byte(l&0xFF),
			byte((r>>16)&0xFF), byte((r>>8)&0xFF), byte(r&0xFF),
		)
	}
	out = append(out, make([]byte, mmdbDataSepSize)...)
	out = append(out, b.data...)
	out = append(out, mmdbMetadataMarker...)
	meta := mmdbEncMap([][2][]byte{
		{mmdbEncString("binary_format_major_version"), mmdbEncUint16(2)},
		{mmdbEncString("binary_format_minor_version"), mmdbEncUint16(0)},
		{mmdbEncString("node_count"), mmdbEncUint32(nodeCount)},
		{mmdbEncString("record_size"), mmdbEncUint16(24)},
		{mmdbEncString("ip_version"), mmdbEncUint16(6)},
		{mmdbEncString("database_type"), mmdbEncString("udns-Test-Country")},
	})
	return append(out, meta...)
}

func mmdbEncHeader(typ byte, size uint32) []byte {
	if size >= 29 {
		panic("test MMDB header size >= 29")
	}
	sz := byte(size)
	var out []byte
	if typ >= 7 {
		out = append(out, sz, typ-7)
	} else {
		out = append(out, (typ<<5)|sz)
	}
	return out
}

func mmdbEncString(s string) []byte {
	return append(mmdbEncHeader(2, uint32(len(s))), s...) //nolint:gosec // G115: small test strings
}

func mmdbEncUint16(v uint16) []byte {
	if v == 0 {
		return mmdbEncHeader(5, 0)
	}
	if v <= 0xFF {
		return append(mmdbEncHeader(5, 1), byte(v))
	}
	return append(mmdbEncHeader(5, 2), byte(v>>8), byte(v&0xFF))
}

func mmdbEncUint32(v uint32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	i := 0
	for i < 4 && buf[i] == 0 {
		i++
	}
	return append(mmdbEncHeader(6, uint32(4-i)), buf[i:]...) //nolint:gosec // G115: 0..4
}

func mmdbEncMap(pairs [][2][]byte) []byte {
	out := mmdbEncHeader(7, uint32(len(pairs))) //nolint:gosec // G115: small test map
	for _, p := range pairs {
		out = append(out, p[0]...)
		out = append(out, p[1]...)
	}
	return out
}

func buildTestGeoIPFile(t testing.TB, entries map[string]string) string {
	t.Helper()
	var b testMMDBBuilder
	for cidr, iso := range entries {
		b.addCountry(cidr, iso)
	}
	path := filepath.Join(t.TempDir(), "test.mmdb")
	must(t, os.WriteFile(path, b.build(), 0o600))
	return path
}

func openTestGeoIPDB(t testing.TB, entries map[string]string) *geoip.DB {
	t.Helper()
	db, err := geoip.Open(buildTestGeoIPFile(t, entries))
	must(t, err)
	return db
}

// --- Helpers for multi-view store mutations ---

func (s *signing) addView(zone, view string, vd store.ViewData) {
	s.t.Helper()
	data, err := store.EncodeViewData(vd)
	must(s.t, err)
	k := store.ZoneViewKey(name(s.t, zone), view)
	var base store.Version
	if found, err := s.Item(s.t.Context(), k); err == nil {
		base = found.Version
	}
	s.commit(store.EditItem{Key: k, Base: base, Value: store.Value{Data: data}})
}

func (s *signing) setView(zone, view, owner string, typ dns.Type, data ...string) {
	s.t.Helper()
	s.setViewTTL(zone, view, owner, typ, 300, data...)
}

func (s *signing) setViewTTL(zone, view, owner string, typ dns.Type, ttl uint32, data ...string) {
	s.t.Helper()
	origin := name(s.t, zone)
	n, err := dns.ParseRelativeName(owner, origin)
	must(s.t, err)
	k := store.RRsetViewKey(origin, view, n, typ)
	item := store.EditItem{Key: k}
	if len(data) > 0 {
		set, err := dns.ParseRRset(n, typ, ttl, data, origin)
		must(s.t, err)
		item.Value.RRset = &set
	}
	if found, err := s.Item(s.t.Context(), k); err == nil {
		item.Base = found.Version
	}
	s.commit(item)
}

func (s *signing) renewOnly(k store.Key) {
	s.t.Helper()
	r := &renewal{zone: k, limit: s.Signer.tuning.inline}
	s.mu.Lock()
	s.renewal = r
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.renewal = nil
		s.mu.Unlock()
	}()
	_, err := s.Resign(s.t.Context(), k)
	must(s.t, err)
}

type countingGeoIP struct {
	inner GeoIP
	calls atomic.Int64
}

func (c *countingGeoIP) Country(ip netip.Addr) (string, bool) {
	c.calls.Add(1)
	if c.inner == nil {
		return "", false
	}
	return c.inner.Country(ip)
}

// --- View selection tests ---

func TestResponderViewSelection(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 0)
	s.set("example", "www", dns.TypeA, "192.0.2.1")
	s.set("example", "shared", dns.TypeTXT, `"from-default"`)
	s.set("example", "alias", dns.TypeCNAME, "www")
	s.set("example", "ext", dns.TypeCNAME, "www.sub.example.")

	// Host a child zone sub.example to confirm CNAME following stops at zone boundaries even in named views.
	s.zone("sub.example", 0)
	s.set("sub.example", "www", dns.TypeA, "192.0.2.250")

	// View priorities:
	// - "alpha" (priority 10): 10.0.0.0/8
	// - "beta"  (priority 10): 10.1.0.0/16 (same priority as alpha -> "alpha" wins by Name ASC for 10.1.x.x!)
	// - "br_or_net" (priority 20): 198.51.100.0/24 OR country BR
	// - "eu" (priority 30): country DE, FR (IPv4 and IPv6)
	s.addView("example", "alpha", store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	s.setView("example", "alpha", "www", dns.TypeA, "10.0.0.10")

	s.addView("example", "beta", store.ViewData{Priority: 10, Networks: []string{"10.1.0.0/16", "172.16.0.0/12"}})
	s.setView("example", "beta", "www", dns.TypeA, "172.16.0.20")

	s.addView("example", "br_or_net", store.ViewData{Priority: 20, Networks: []string{"198.51.100.0/24"}, Countries: []string{"BR"}})
	s.setView("example", "br_or_net", "www", dns.TypeA, "198.51.100.55")

	s.addView("example", "eu", store.ViewData{Priority: 30, Countries: []string{"DE", "FR"}})
	s.setView("example", "eu", "www", dns.TypeA, "203.0.113.49")

	geoPath := buildTestGeoIPFile(t, map[string]string{
		"198.18.0.0/16":    "BR",
		"203.0.113.0/24":   "DE",
		"2001:db8:de::/48": "DE",
		"2001:db8:f1::/48": "FR",
	})
	watcher := geoip.NewWatcher(geoip.WatcherOptions{File: geoPath})
	if !watcher.Status().Loaded {
		t.Fatal("expected GeoIP watcher to load test MMDB")
	}

	r := NewResponderWithOptions(ResponderOptions{
		Source: s.Store,
		GeoIP:  watcher,
		Logger: &logs{},
	})

	queryFrom := func(ip, owner string, typ dns.Type) Reply {
		t.Helper()
		buf := make([]byte, dns.MaxMessageLen)
		return r.Respond(buf, Query{
			Message:   ask(owner, typ).pack(t),
			Source:    netip.MustParseAddr(ip),
			Transport: TCP,
		})
	}

	cases := []struct {
		name     string
		ip       string
		owner    string
		typ      dns.Type
		wantView string
		wantData string
	}{
		{"priority tie-break by name ASC", "10.1.2.3", "www.example", dns.TypeA, "alpha", "10.0.0.10"},
		{"IPv4-in-IPv6 mapped matches IPv4 network", "::ffff:10.9.8.7", "www.example", dns.TypeA, "alpha", "10.0.0.10"},
		{"second network-only rule", "172.16.5.5", "www.example", dns.TypeA, "beta", "172.16.0.20"},
		{"combined rule matched by network", "198.51.100.7", "www.example", dns.TypeA, "br_or_net", "198.51.100.55"},
		{"combined rule matched by country", "198.18.1.1", "www.example", dns.TypeA, "br_or_net", "198.51.100.55"},
		{"country rule IPv4", "203.0.113.99", "www.example", dns.TypeA, "eu", "203.0.113.49"},
		{"country rule IPv6", "2001:db8:f1::42", "www.example", dns.TypeA, "eu", "203.0.113.49"},
		{"inherited default record in named view", "2001:db8:de::1", "shared.example", dns.TypeTXT, "eu", `"from-default"`},
		{"CNAME followed within same named view", "203.0.113.99", "alias.example", dns.TypeA, "eu", "203.0.113.49"},
		{"fallback to default view", "192.0.2.99", "www.example", dns.TypeA, "", "192.0.2.1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := queryFrom(tc.ip, tc.owner, tc.typ)
			if rep.View != tc.wantView {
				t.Errorf("Reply.View = %q, want %q", rep.View, tc.wantView)
			}
			got := show(t, rep.Message)
			if !strings.HasPrefix(got, "NOERROR AA") || !strings.Contains(got, tc.wantData) {
				t.Errorf("got %s, want NOERROR AA containing %s", got, tc.wantData)
			}
		})
	}

	// CNAME pointing into another hosted zone (sub.example) must NOT be followed even from a named view.
	repExt := queryFrom("203.0.113.99", "ext.example", dns.TypeA)
	if repExt.View != "eu" {
		t.Errorf("ext.example View = %q, want eu", repExt.View)
	}
	if got := show(t, repExt.Message); !strings.Contains(got, "CNAME www.sub.example.") || strings.Contains(got, "192.0.2.250") {
		t.Errorf("CNAME crossed zone boundary in view: %s", got)
	}

	// With GeoIP == nil, country conditions never match, while network conditions keep working (specs/017:26).
	rNoGeo := NewResponderWithOptions(ResponderOptions{Source: s.Store, Logger: &logs{}})
	buf := make([]byte, dns.MaxMessageLen)
	repNoGeo := rNoGeo.Respond(buf, Query{
		Message:   ask("www.example", dns.TypeA).pack(t),
		Source:    netip.MustParseAddr("203.0.113.99"),
		Transport: UDP,
	})
	if repNoGeo.View != "" || !strings.Contains(show(t, repNoGeo.Message), "192.0.2.1") {
		t.Errorf("GeoIP nil should fall back to default: view=%q reply=%s", repNoGeo.View, show(t, repNoGeo.Message))
	}
	repNetOnly := rNoGeo.Respond(buf, Query{
		Message:   ask("www.example", dns.TypeA).pack(t),
		Source:    netip.MustParseAddr("10.0.0.5"),
		Transport: UDP,
	})
	if repNetOnly.View != "alpha" || !strings.Contains(show(t, repNetOnly.Message), "10.0.0.10") {
		t.Errorf("network view with GeoIP nil failed: view=%q reply=%s", repNetOnly.View, show(t, repNetOnly.Message))
	}

	// RFC 2136 DNS UPDATE always targets the default zone (not a named view), even from a view-matching IP.
	clock := &sharedClock{t: time.Now()}
	tsigClient, tsigKey := newTSIGClient(t, "upd-view.example", dns.TSIGHMACSHA256)
	rUpd := NewResponderWithOptions(ResponderOptions{
		Source: s.Store,
		GeoIP:  watcher,
		Logger: &logs{},
		Keys:   staticTSIGKeys{tsigClient.name: {Key: tsigKey}},
		Now:    clock.now,
		Update: dohUpdateFunc(func(_ context.Context, _ TSIGKey, _ *dns.Update) dns.RCode { return dns.RCodeNoError }),
	})
	updWire, _ := tsigClient.sign(t, buildUpdate(t, 0x5501, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil), clock.now())
	repUpd := rUpd.Respond(buf, Query{
		Message:   updWire,
		Source:    netip.MustParseAddr("10.0.0.5"),
		Transport: TCP,
	})
	if repUpd.RCode != dns.RCodeNoError || repUpd.View != "" {
		t.Errorf("UPDATE reply: rcode=%v view=%q, want NOERROR and empty view", repUpd.RCode, repUpd.View)
	}
}

func TestResponderViewLazyGeoIP(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 0)
	s.set("example", "www", dns.TypeA, "192.0.2.1")
	s.zone("plain", 0)
	s.set("plain", "www", dns.TypeA, "192.0.2.2")

	s.addView("example", "v1_net", store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	s.setView("example", "v1_net", "www", dns.TypeA, "10.0.0.1")

	s.addView("example", "v2_both", store.ViewData{Priority: 20, Networks: []string{"172.16.0.0/16"}, Countries: []string{"US"}})
	s.setView("example", "v2_both", "www", dns.TypeA, "172.16.0.1")

	s.addView("example", "v3_ca", store.ViewData{Priority: 30, Countries: []string{"CA"}})
	s.setView("example", "v3_ca", "www", dns.TypeA, "198.51.100.1")

	s.addView("example", "v4_jp", store.ViewData{Priority: 40, Countries: []string{"JP"}})
	s.setView("example", "v4_jp", "www", dns.TypeA, "203.0.113.1")

	db := openTestGeoIPDB(t, map[string]string{
		"198.18.1.0/24": "JP",
		"198.18.2.0/24": "AU",
	})
	counter := &countingGeoIP{inner: db}
	r := NewResponderWithOptions(ResponderOptions{Source: s.Store, GeoIP: counter, Logger: &logs{}})
	buf := make([]byte, dns.MaxMessageLen)

	run := func(owner, ip string) (Reply, int64) {
		counter.calls.Store(0)
		rep := r.Respond(buf, Query{
			Message:   ask(owner, dns.TypeA).pack(t),
			Source:    netip.MustParseAddr(ip),
			Transport: UDP,
		})
		return rep, counter.calls.Load()
	}

	// 1. Zone without named views -> 0 GeoIP calls.
	if _, calls := run("www.plain", "198.18.1.1"); calls != 0 {
		t.Errorf("zone without views: GeoIP calls = %d, want 0", calls)
	}
	// 2. First rule matches by Networks -> 0 GeoIP calls.
	if rep, calls := run("www.example", "10.1.2.3"); rep.View != "v1_net" || calls != 0 {
		t.Errorf("network-only match: view=%q calls=%d, want v1_net and 0", rep.View, calls)
	}
	// 3. Rule with both Networks and Countries matched by Networks -> 0 GeoIP calls.
	if rep, calls := run("www.example", "172.16.5.5"); rep.View != "v2_both" || calls != 0 {
		t.Errorf("combined rule matched by network: view=%q calls=%d, want v2_both and 0", rep.View, calls)
	}
	// 4. Multiple country rules evaluated until 4th matches -> exactly 1 GeoIP call.
	if rep, calls := run("www.example", "198.18.1.42"); rep.View != "v4_jp" || calls != 1 {
		t.Errorf("4th country rule match: view=%q calls=%d, want v4_jp and 1", rep.View, calls)
	}
	// 5. Multiple country rules evaluated, none match -> still at most 1 GeoIP call.
	if rep, calls := run("www.example", "198.18.2.42"); rep.View != "" || calls != 1 {
		t.Errorf("no country rule match: view=%q calls=%d, want default and 1", rep.View, calls)
	}
}

func TestResponderViewWithheldServFailAndQueryLogTransports(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 0)
	s.set("example", "www", dns.TypeA, "192.0.2.1")
	s.addView("example", "corp", store.ViewData{Priority: 10, Networks: []string{"127.0.0.0/8", "::1/128", "10.20.0.0/16"}})
	s.setView("example", "corp", "www", dns.TypeA, "10.20.0.1")

	var mu sync.Mutex
	var events []QueryLogEvent
	r := NewResponderWithOptions(ResponderOptions{
		Source:       s.Store,
		Logger:       &logs{},
		ZoneQueryLog: func(z dns.Name) bool { return z.Equal(name(t, "example")) },
		OnQueryLog: func(ev QueryLogEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})

	cert := testSelfSignedCert(t, "views.example")
	l := startAt(t, Options{
		Address:    "127.0.0.1:0",
		DoTAddress: "127.0.0.1:0",
		TLSConfig:  testDoTTLSConfig(&cert),
		Handler:    r.Respond,
	}, testTuning())

	q := ask("www.example", dns.TypeA).pack(t)
	// UDP (127.0.0.1 -> matches view "corp")
	if got := show(t, dial(t, l, "udp").ask(q)); !strings.Contains(got, "10.20.0.1") {
		t.Fatalf("UDP view reply: %s", got)
	}
	// TCP (127.0.0.1 -> matches view "corp")
	if got := show(t, dial(t, l, "tcp").ask(q)); !strings.Contains(got, "10.20.0.1") {
		t.Fatalf("TCP view reply: %s", got)
	}
	// DoT (127.0.0.1 -> matches view "corp")
	if got := show(t, dotAsk(t, dialDoT(t, l.DoTAddrs()[0], nil), q)); !strings.Contains(got, "10.20.0.1") {
		t.Fatalf("DoT view reply: %s", got)
	}
	// DoH from view IP -> view "corp"
	repDoHView, lim, ok := r.RespondDoH(t.Context(), netip.MustParseAddr("10.20.3.4"), 44300, q)
	if !ok || lim || !strings.Contains(show(t, repDoHView), "10.20.0.1") {
		t.Fatalf("DoH view reply: ok=%v lim=%v %s", ok, lim, show(t, repDoHView))
	}
	// DoH from non-matching IP -> default view ""
	repDoHDef, lim, ok := r.RespondDoH(t.Context(), netip.MustParseAddr("192.0.2.50"), 44301, q)
	if !ok || lim || !strings.Contains(show(t, repDoHDef), "192.0.2.1") {
		t.Fatalf("DoH default reply: ok=%v lim=%v %s", ok, lim, show(t, repDoHDef))
	}

	must(t, l.Shutdown(t.Context()))

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 5 {
		t.Fatalf("got %d QueryLogEvents, want 5: %+v", len(events), events)
	}
	wantByTransport := map[string]string{
		"udp:127.0.0.1":  "corp",
		"tcp:127.0.0.1":  "corp",
		"dot:127.0.0.1":  "corp",
		"doh:10.20.3.4":  "corp",
		"doh:192.0.2.50": "",
	}
	for _, ev := range events {
		k := ev.Transport.String() + ":" + ev.Source.String()
		wantView, exists := wantByTransport[k]
		if !exists {
			t.Errorf("unexpected QueryLogEvent %+v", ev)
			continue
		}
		if ev.View != wantView || ev.Zone != "example" || ev.RCode != dns.RCodeNoError {
			t.Errorf("event %s: got view=%q zone=%q rcode=%v, want view=%q zone=example NOERROR", k, ev.View, ev.Zone, ev.RCode, wantView)
		}
		delete(wantByTransport, k)
	}
	if len(wantByTransport) != 0 {
		t.Errorf("missing QueryLogEvents: %v", wantByTransport)
	}
}

func TestRespondViewsZeroAllocs(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 0)
	s.set("example", "www", dns.TypeA, "192.0.2.1")
	s.zone("plain", 0)
	s.set("plain", "www", dns.TypeA, "192.0.2.2")

	s.addView("example", "v1", store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	s.setView("example", "v1", "www", dns.TypeA, "10.0.0.1")
	s.addView("example", "v2", store.ViewData{Priority: 20, Networks: []string{"172.16.0.0/12"}})
	s.setView("example", "v2", "www", dns.TypeA, "172.16.0.1")
	s.addView("example", "v3", store.ViewData{Priority: 30, Countries: []string{"BR"}})
	s.setView("example", "v3", "www", dns.TypeA, "198.51.100.1")
	s.addView("example", "v4", store.ViewData{Priority: 40, Countries: []string{"DE"}})
	s.setView("example", "v4", "www", dns.TypeA, "203.0.113.1")
	s.addView("example", "v5", store.ViewData{Priority: 50, Networks: []string{"2001:db8:5::/48"}, Countries: []string{"JP"}})
	s.setView("example", "v5", "www", dns.TypeA, "198.18.0.5")

	geoPath := buildTestGeoIPFile(t, map[string]string{
		"198.18.10.0/24": "BR",
		"198.18.20.0/24": "DE",
		"198.18.30.0/24": "JP",
	})
	db, err := geoip.Open(geoPath)
	must(t, err)
	watcher := geoip.NewWatcher(geoip.WatcherOptions{File: geoPath})

	buf := make([]byte, MaxUDPSize)
	qView := ask("www.example", dns.TypeA).pack(t)
	qPlain := ask("www.plain", dns.TypeA).pack(t)

	for _, geoCase := range []struct {
		name string
		geo  GeoIP
	}{
		{"DB", db},
		{"Watcher", watcher},
	} {
		t.Run(geoCase.name, func(t *testing.T) {
			r := NewResponderWithOptions(ResponderOptions{Source: s.Store, GeoIP: geoCase.geo, Logger: &logs{}})

			// Baseline Respond allocations for a zone without views (only Unpack allocates the question name).
			baseAllocs := testing.AllocsPerRun(50, func() {
				_ = r.Respond(buf, Query{Message: qPlain, Source: netip.MustParseAddr("192.0.2.9"), Transport: UDP})
			})

			cases := []struct {
				name     string
				ip       netip.Addr
				wantView string
			}{
				{"network match", netip.MustParseAddr("10.1.2.3"), "v1"},
				{"country match", netip.MustParseAddr("198.18.30.9"), "v5"},
				{"default fallback", netip.MustParseAddr("192.0.2.9"), ""},
			}

			for _, tc := range cases {
				// 1. Hot-path view selection + answer building (r.respond with pre-unpacked query): literal 0 allocs/op.
				var a answer
				a.buf = buf
				must(t, a.query.Unpack(qView))
				allocsHot := testing.AllocsPerRun(100, func() {
					a.buf = buf
					a.reply = Reply{}
					rep := r.respond(&a, tc.ip)
					if rep.View != tc.wantView || rep.RCode != dns.RCodeNoError {
						t.Fatalf("%s: got view=%q rcode=%v", tc.name, rep.View, rep.RCode)
					}
				})
				if allocsHot != 0 {
					t.Errorf("%s: r.respond allocs = %v, want 0", tc.name, allocsHot)
				}

				// 2. Full r.Respond with 5 views must allocate zero extra objects over baseline.
				allocsFull := testing.AllocsPerRun(50, func() {
					rep := r.Respond(buf, Query{Message: qView, Source: tc.ip, Transport: UDP})
					if rep.View != tc.wantView || rep.RCode != dns.RCodeNoError {
						t.Fatalf("%s: Respond got view=%q rcode=%v", tc.name, rep.View, rep.RCode)
					}
				})
				if allocsFull > baseAllocs {
					t.Errorf("%s: Respond allocs = %v, baseline = %v (extra allocs in view path)", tc.name, allocsFull, baseAllocs)
				}
			}
		})
	}
}

func BenchmarkRespondWith5Views(b *testing.B) {
	s := newSigning(b)
	s.zone("example", 10)
	s.set("example", "www", dns.TypeA, "192.0.2.1")

	s.addView("example", "v1", store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	s.setView("example", "v1", "www", dns.TypeA, "10.0.0.1")
	s.addView("example", "v2", store.ViewData{Priority: 20, Networks: []string{"172.16.0.0/12"}})
	s.setView("example", "v2", "www", dns.TypeA, "172.16.0.1")
	s.addView("example", "v3", store.ViewData{Priority: 30, Countries: []string{"BR"}})
	s.setView("example", "v3", "www", dns.TypeA, "198.51.100.1")
	s.addView("example", "v4", store.ViewData{Priority: 40, Countries: []string{"DE"}})
	s.setView("example", "v4", "www", dns.TypeA, "203.0.113.1")
	s.addView("example", "v5", store.ViewData{Priority: 50, Networks: []string{"2001:db8:5::/48"}, Countries: []string{"JP"}})
	s.setView("example", "v5", "www", dns.TypeA, "198.18.0.5")

	s.start(s.tuning())
	s.step("example", store.EnableDNSSEC)

	db := openTestGeoIPDB(b, map[string]string{
		"198.18.10.0/24": "BR",
		"198.18.20.0/24": "DE",
		"198.18.30.0/24": "JP",
	})
	r := NewResponderWithOptions(ResponderOptions{Source: s.Store, GeoIP: db, Logger: &logs{}})

	q := askDO("www.example", dns.TypeA, MaxUDPSize).pack(b)
	buf := make([]byte, MaxUDPSize)

	for _, tc := range []struct {
		name string
		ip   netip.Addr
	}{
		{"network_first", netip.MustParseAddr("10.1.2.3")},
		{"country_last", netip.MustParseAddr("198.18.30.9")},
		{"default_fallback", netip.MustParseAddr("192.0.2.9")},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				rep := r.Respond(buf, Query{Message: q, Source: tc.ip, Transport: UDP})
				if rep.RCode != dns.RCodeNoError {
					b.Fatalf("unexpected rcode %v", rep.RCode)
				}
			}
		})
	}
}

// --- Multi-view DNSSEC signing, validation, renewal, rotation, and apart tests ---

func TestSignerMultiViewDNSSECValidation(t *testing.T) {
	for _, denial := range []struct {
		name  string
		value store.Denial
	}{
		{"NSEC3", store.DenialNSEC3},
		{"NSEC", store.DenialNSEC},
	} {
		t.Run(denial.name, func(t *testing.T) {
			s := newSigning(t)
			s.zone("example", 0)
			s.set("example", "www", dns.TypeA, "192.0.2.1")
			s.set("example", "www", dns.TypeAAAA, "2001:db8::1")
			s.set("example", "shared", dns.TypeA, "192.0.2.100")
			s.set("example", "info", dns.TypeTXT, `"default-info"`)
			s.set("example", "alias", dns.TypeCNAME, "www")
			s.set("example", "*.wild", dns.TypeTXT, `"default-wild"`)

			// View 1: internal network.
			s.addView("example", "internal", store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
			s.setView("example", "internal", "www", dns.TypeA, "10.0.0.1")
			s.setView("example", "internal", "info", dns.TypeTXT, `"internal-info"`)
			s.setView("example", "internal", "only-int", dns.TypeA, "10.0.0.99")
			s.setView("example", "internal", "*.wild", dns.TypeTXT, `"internal-wild"`)

			// View 2: European Union by GeoIP country.
			s.addView("example", "eu", store.ViewData{Priority: 20, Countries: []string{"DE"}})
			s.setView("example", "eu", "www", dns.TypeA, "203.0.113.1")
			s.setView("example", "eu", "www", dns.TypeAAAA, "2001:db8:de::1")
			s.setView("example", "eu", "info", dns.TypeTXT, `"eu-info"`)
			s.setView("example", "eu", "only-eu", dns.TypeA, "203.0.113.99")

			s.start(s.tuning())
			s.step("example", store.EnableDNSSEC)
			if denial.value == store.DenialNSEC {
				s.step("example", store.SetDenial)
			}

			// Extract the single default-zone DNSKEY and DS record.
			defKey := store.ZoneKey(name(t, "example"))
			d, err := s.DNSSEC(defKey)
			must(t, err)
			if len(d.Keys) != 1 {
				t.Fatalf("expected 1 DNSSEC key, got %d", len(d.Keys))
			}
			pubKey, err := dnssec.ParsePublicKey(d.Keys[0].PublicKey)
			must(t, err)
			expectedDS := pubKey.DS(defKey.Zone)

			watcher := geoip.NewWatcher(geoip.WatcherOptions{
				File: buildTestGeoIPFile(t, map[string]string{"203.0.113.0/24": "DE"}),
			})
			r := NewResponderWithOptions(ResponderOptions{Source: s.Store, GeoIP: watcher, Logger: &logs{}})

			validateQuery := func(ip, owner string, typ dns.Type, wantView string, wantKind validate.Kind, wantSubstr string) {
				t.Helper()
				buf := make([]byte, dns.MaxMessageLen)
				rep := r.Respond(buf, Query{
					Message:   askDO(owner, typ, 0).pack(t),
					Source:    netip.MustParseAddr(ip),
					Transport: TCP,
				})
				if rep.View != wantView {
					t.Fatalf("%s from %s: View = %q, want %q", owner, ip, rep.View, wantView)
				}
				var m dns.Message
				must(t, m.Unpack(rep.Message))
				v := validate.Validator{
					Zone: defKey.Zone,
					Now:  s.clock.now(),
					Keys: [][]byte{d.Keys[0].PublicKey},
				}
				kind, err := v.Message(&m)
				if err != nil {
					t.Fatalf("%s %s (view=%q, denial=%s): validation failed: %v\nreply: %s", owner, typ, wantView, denial.name, err, show(t, rep.Message))
				}
				if kind != wantKind {
					t.Errorf("%s %s (view=%q): kind = %q, want %q", owner, typ, wantView, kind, wantKind)
				}
				if wantSubstr != "" && !strings.Contains(show(t, rep.Message), wantSubstr) {
					t.Errorf("%s %s (view=%q): reply %s missing %q", owner, typ, wantView, show(t, rep.Message), wantSubstr)
				}
			}

			// Verify DNSKEY DS matches the default zone DS across all views.
			for _, ip := range []string{"192.0.2.50", "10.1.1.1", "203.0.113.50"} {
				buf := make([]byte, dns.MaxMessageLen)
				rep := r.Respond(buf, Query{
					Message:   askDO("example", dns.TypeDNSKEY, 0).pack(t),
					Source:    netip.MustParseAddr(ip),
					Transport: TCP,
				})
				var m dns.Message
				must(t, m.Unpack(rep.Message))
				foundDS := false
				for rec := range m.Records(dns.SectionAnswer) {
					if rec.Type == dns.TypeDNSKEY {
						pk, err := dnssec.ParsePublicKey(rec.Data)
						must(t, err)
						if bytes.Equal(pk.DS(defKey.Zone), expectedDS) {
							foundDS = true
						}
					}
				}
				if !foundDS {
					t.Fatalf("DNSKEY from %s (view=%q) does not match default zone DS", ip, rep.View)
				}
			}

			// Positive, CNAME, wildcard, NXDOMAIN, and NODATA checks across default, internal, and eu views.
			// Default view (192.0.2.50)
			validateQuery("192.0.2.50", "www.example", dns.TypeA, "", validate.Positive, "192.0.2.1")
			validateQuery("192.0.2.50", "www.example", dns.TypeAAAA, "", validate.Positive, "2001:db8::1")
			validateQuery("192.0.2.50", "info.example", dns.TypeTXT, "", validate.Positive, `"default-info"`)
			validateQuery("192.0.2.50", "alias.example", dns.TypeA, "", validate.Positive, "192.0.2.1")
			validateQuery("192.0.2.50", "a.wild.example", dns.TypeTXT, "", validate.Positive, `"default-wild"`)
			validateQuery("192.0.2.50", "a.wild.example", dns.TypeA, "", validate.NoData, "")
			validateQuery("192.0.2.50", "info.example", dns.TypeA, "", validate.NoData, "")
			validateQuery("192.0.2.50", "missing.example", dns.TypeA, "", validate.NoName, "")
			validateQuery("192.0.2.50", "only-int.example", dns.TypeA, "", validate.NoName, "")
			validateQuery("192.0.2.50", "only-eu.example", dns.TypeA, "", validate.NoName, "")

			// Internal view (10.1.1.1)
			validateQuery("10.1.1.1", "www.example", dns.TypeA, "internal", validate.Positive, "10.0.0.1")
			validateQuery("10.1.1.1", "www.example", dns.TypeAAAA, "internal", validate.Positive, "2001:db8::1")
			validateQuery("10.1.1.1", "info.example", dns.TypeTXT, "internal", validate.Positive, `"internal-info"`)
			validateQuery("10.1.1.1", "alias.example", dns.TypeA, "internal", validate.Positive, "10.0.0.1")
			validateQuery("10.1.1.1", "only-int.example", dns.TypeA, "internal", validate.Positive, "10.0.0.99")
			validateQuery("10.1.1.1", "only-int.example", dns.TypeAAAA, "internal", validate.NoData, "")
			validateQuery("10.1.1.1", "only-eu.example", dns.TypeA, "internal", validate.NoName, "")
			validateQuery("10.1.1.1", "a.wild.example", dns.TypeTXT, "internal", validate.Positive, `"internal-wild"`)
			validateQuery("10.1.1.1", "a.wild.example", dns.TypeA, "internal", validate.NoData, "")
			validateQuery("10.1.1.1", "missing.example", dns.TypeA, "internal", validate.NoName, "")

			// EU view (203.0.113.50 -> DE)
			validateQuery("203.0.113.50", "www.example", dns.TypeA, "eu", validate.Positive, "203.0.113.1")
			validateQuery("203.0.113.50", "www.example", dns.TypeAAAA, "eu", validate.Positive, "2001:db8:de::1")
			validateQuery("203.0.113.50", "info.example", dns.TypeTXT, "eu", validate.Positive, `"eu-info"`)
			validateQuery("203.0.113.50", "alias.example", dns.TypeA, "eu", validate.Positive, "203.0.113.1")
			validateQuery("203.0.113.50", "only-eu.example", dns.TypeA, "eu", validate.Positive, "203.0.113.99")
			validateQuery("203.0.113.50", "only-eu.example", dns.TypeTXT, "eu", validate.NoData, "")
			validateQuery("203.0.113.50", "only-int.example", dns.TypeA, "eu", validate.NoName, "")
			validateQuery("203.0.113.50", "a.wild.example", dns.TypeTXT, "eu", validate.Positive, `"default-wild"`)
			validateQuery("203.0.113.50", "missing.example", dns.TypeA, "eu", validate.NoName, "")

			// Updating default zone re-signs default + ALL views automatically.
			s.set("example", "shared", dns.TypeA, "192.0.2.200")
			s.set("example", "added", dns.TypeTXT, `"fresh"`)
			for _, tc := range []struct {
				ip, view string
			}{
				{"192.0.2.50", ""},
				{"10.1.1.1", "internal"},
				{"203.0.113.50", "eu"},
			} {
				validateQuery(tc.ip, "shared.example", dns.TypeA, tc.view, validate.Positive, "192.0.2.200")
				validateQuery(tc.ip, "added.example", dns.TypeTXT, tc.view, validate.Positive, `"fresh"`)
			}

			// Updating only view "eu" re-signs "eu" keeping the same DS, without affecting default or "internal".
			s.setView("example", "eu", "www", dns.TypeA, "203.0.113.77")
			validateQuery("203.0.113.50", "www.example", dns.TypeA, "eu", validate.Positive, "203.0.113.77")
			validateQuery("192.0.2.50", "www.example", dns.TypeA, "", validate.Positive, "192.0.2.1")
			validateQuery("10.1.1.1", "www.example", dns.TypeA, "internal", validate.Positive, "10.0.0.1")
		})
	}
}

func TestSignerMultiViewLifecycleRollRenewExpireAndApart(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 2)
	s.set("example", "www", dns.TypeA, "192.0.2.1")

	s.addView("example", "internal", store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	s.setView("example", "internal", "www", dns.TypeA, "10.0.0.1")
	s.addView("example", "eu", store.ViewData{Priority: 20, Networks: []string{"203.0.113.0/24"}})
	s.setView("example", "eu", "www", dns.TypeA, "203.0.113.1")

	s.start(s.tuning())
	defKey := store.ZoneKey(name(t, "example"))
	viewIntKey := store.ZoneViewKey(name(t, "example"), "internal")
	viewEUKey := store.ZoneViewKey(name(t, "example"), "eu")

	assertNoViewWaits := func(stage string) {
		t.Helper()
		waits, err := s.Waits(t.Context())
		must(t, err)
		for _, w := range waits {
			if w.Zone.View != "" {
				t.Fatalf("%s: found duplicated wait for named view %s (id=%s)", stage, w.Zone, w.ID)
			}
		}
		if s.logged("cannot end a step of DNSSEC") {
			t.Fatalf("%s: unexpected ChangeDNSSEC failure in logs: %v", stage, s.log.lines)
		}
		st := s.Stats()
		totalSteps := 0
		for _, n := range st.Steps {
			totalSteps += n
		}
		if totalSteps > 1 {
			t.Fatalf("%s: Stats.Steps counted %d zones (views duplicated): %v", stage, totalSteps, st.Steps)
		}
	}

	// 1. Enable DNSSEC, wait ZoneTTL, show DS (markShown), confirm DS.
	s.step("example", store.EnableDNSSEC)
	s.pass(0)
	assertNoViewWaits("after EnableDNSSEC")
	s.pass(time.Hour)
	st, err := s.Status(defKey)
	must(t, err)
	if len(st.DS) != 1 {
		t.Fatalf("expected 1 DS after wait, got %d (step=%s)", len(st.DS), st.Step)
	}
	assertNoViewWaits("after Status markShown")
	s.step("example", store.ConfirmDS)
	s.pass(0)
	assertNoViewWaits("after ConfirmDS")

	// Stats should report 3 signed zones (default + 2 views) and 1 DNSSEC step.
	stats := s.Stats()
	if stats.Zones[StateSigned] != 3 || stats.Expired != 0 {
		t.Fatalf("Stats after ConfirmDS = %+v, want 3 signed, 0 expired", stats)
	}

	// 2. Roll key: both default and views sign with both keys, then ConfirmDS + wait + FinishDNSSEC removes old key.
	s.step("example", store.RollDNSSECKey)
	s.pass(0)
	assertNoViewWaits("after RollDNSSECKey")

	// Verify both views sign with both key1 and key2 during roll.
	for _, k := range []store.Key{defKey, viewIntKey, viewEUKey} {
		sz, err := s.SecureZone(k)
		must(t, err)
		if !signsWith(sz.Served, &sz.DNSSEC.Keys[0]) || !signsWith(sz.Served, &sz.DNSSEC.Keys[1]) {
			t.Fatalf("%s not signed with both roll keys", k)
		}
	}

	s.pass(time.Hour)
	s.step("example", store.ConfirmDS)
	s.pass(0)
	assertNoViewWaits("after roll ConfirmDS")

	// Advance past DS TTL -> tend automatically runs FinishDNSSEC ONLY on default zone, re-signing all views.
	s.pass(48 * time.Hour)
	assertNoViewWaits("after roll FinishDNSSEC")
	d, err := s.DNSSEC(defKey)
	must(t, err)
	if d.State != store.DNSSECActive || len(d.Keys) != 1 {
		t.Fatalf("expected roll finished with 1 active key, got state=%s keys=%d", d.State, len(d.Keys))
	}
	for _, k := range []store.Key{defKey, viewIntKey, viewEUKey} {
		sz, err := s.SecureZone(k)
		must(t, err)
		if !signsWith(sz.Served, &d.Keys[0]) || len(signedZone(sz.Served).Keys()) != 1 {
			t.Fatalf("%s still has old key after roll finish", k)
		}
	}

	// 3. Spare key stops signing after 24h on BOTH default zone AND named views.
	s.step("example", store.RollDNSSECKey)
	s.step("example", store.CancelDNSSEC)
	s.pass(0)
	d, err = s.DNSSEC(defKey)
	must(t, err)
	if len(d.Keys) != 2 || d.Keys[1].Role != store.KeySpare {
		t.Fatalf("expected 1 active + 1 spare key, got %+v", d.Keys)
	}
	for _, k := range []store.Key{defKey, viewIntKey, viewEUKey} {
		sz, err := s.SecureZone(k)
		must(t, err)
		if !signsWith(sz.Served, &d.Keys[1]) {
			t.Fatalf("%s should still sign with spare key before 24h", k)
		}
	}
	s.pass(25 * time.Hour)
	assertNoViewWaits("after spare stops signing")
	for _, k := range []store.Key{defKey, viewIntKey, viewEUKey} {
		sz, err := s.SecureZone(k)
		must(t, err)
		if signsWith(sz.Served, &d.Keys[1]) {
			t.Fatalf("%s still signed with spare key after 25h", k)
		}
		if !signsWith(sz.Served, &d.Keys[0]) {
			t.Fatalf("%s missing active key signature after spare stopped signing", k)
		}
	}

	// 4. Periodic signature renewal renews both default zone AND named views.
	s.pass(dnssec.Validity - renewBefore + time.Hour)
	for range 12 {
		s.renew(t.Context())
		s.clock.add(3 * time.Hour)
		s.ran.Add(int64(3 * time.Hour))
	}
	now := s.clock.now()
	for _, k := range []store.Key{defKey, viewIntKey, viewEUKey} {
		sz, err := s.SecureZone(k)
		must(t, err)
		if left := signedZone(sz.Served).TimeLeft(now); left < renewBefore {
			t.Errorf("%s was not renewed: TimeLeft = %v, want >= %v", k, left, renewBefore)
		}
	}

	// 5. Expiration detection in Stats and report covers named views even when the default zone is fresh.
	// Genuinely renew ONLY the default zone so ONLY named views expire when advancing past Validity.
	s.clock.add(dnssec.Validity - time.Hour)
	s.ran.Add(int64(dnssec.Validity - time.Hour))
	s.renewOnly(defKey)
	s.clock.add(2 * time.Hour)
	s.ran.Add(int64(2 * time.Hour))
	expNow := s.clock.now()
	defSZ, err := s.SecureZone(defKey)
	must(t, err)
	if left := signedZone(defSZ.Served).TimeLeft(expNow); left <= time.Hour {
		t.Fatalf("default zone was not genuinely renewed: TimeLeft = %v, want > 1h", left)
	}
	for _, vk := range []store.Key{viewIntKey, viewEUKey} {
		vsz, err := s.SecureZone(vk)
		must(t, err)
		if left := signedZone(vsz.Served).TimeLeft(expNow); left != 0 {
			t.Fatalf("named view %s should be expired: TimeLeft = %v, want 0", vk, left)
		}
	}
	stExp := s.Stats()
	if stExp.Expired != 2 || stExp.Left != 0 {
		t.Errorf("expected exactly 2 expired named views (default fresh): Expired=%d Left=%v", stExp.Expired, stExp.Left)
	}
	if s.logged("signatures that are out of their time") {
		t.Fatalf("unexpected prior expiration log before report(): %v", s.log.lines)
	}
	s.report()
	if !s.logged("signatures that are out of their time", fmt.Sprintf("zones=%v", log.Int("zones", 2))) {
		t.Errorf("report() did not log expired signatures for named views only: %v", s.log.lines)
	}
	// Renew the expired named views so all served zones are fresh again.
	s.renewOnly(viewIntKey)
	s.renewOnly(viewEUKey)
	if stAfter := s.Stats(); stAfter.Expired != 0 {
		t.Errorf("expected 0 expired after renewing views, got %d", stAfter.Expired)
	}

	// 6. Large view signed apart + withheld SERVFAIL while DS is published (never negative StateSigned!).
	s.restart(func() signerTuning {
		tun := s.tuning()
		tun.inline = 5
		tun.slice = 2
		return tun
	}())
	s.slices.Store(0)
	// Create a new view "big" with enough records to exceed inline=5 -> goes to apart & withheld (DS is published!).
	s.addView("example", "big", store.ViewData{Priority: 5, Networks: []string{"198.51.100.0/24"}})
	origin := name(t, "example")
	bigItems := make([]store.EditItem, 0, 15)
	for i := range 15 {
		n, err := dns.ParseRelativeName(fmt.Sprintf("b%d", i), origin)
		must(t, err)
		set, err := dns.ParseRRset(n, dns.TypeA, 300, []string{"198.51.100.1"}, origin)
		must(t, err)
		bigItems = append(bigItems, store.EditItem{Key: store.RRsetViewKey(origin, "big", n, dns.TypeA), Value: store.Value{RRset: &set}})
	}
	s.commit(bigItems...)

	// While "big" is still signing apart, check stats are non-negative and view responds SERVFAIL if withheld or outdated.
	stApart := s.Stats()
	if stApart.Zones[StateSigned] < 0 {
		t.Fatalf("Stats.Zones[StateSigned] went negative: %+v", stApart.Zones)
	}
	// Verify signing apart finishes cleanly and "big" enters served answers signed and valid.
	s.signedSoon()
	r := NewResponderWithOptions(ResponderOptions{Source: s.Store, Logger: &logs{}})
	buf := make([]byte, dns.MaxMessageLen)
	repBig := r.Respond(buf, Query{
		Message:   askDO("b0.example", dns.TypeA, 0).pack(t),
		Source:    netip.MustParseAddr("198.51.100.9"),
		Transport: TCP,
	})
	if repBig.View != "big" || repBig.RCode != dns.RCodeNoError {
		t.Fatalf("big view after apart: view=%q rcode=%v", repBig.View, repBig.RCode)
	}
	var mBig dns.Message
	must(t, mBig.Unpack(repBig.Message))
	d, err = s.DNSSEC(defKey)
	must(t, err)
	vBig := validate.Validator{Zone: defKey.Zone, Now: s.clock.now(), Keys: [][]byte{d.Keys[0].PublicKey}}
	if kind, err := vBig.Message(&mBig); err != nil || kind != validate.Positive {
		t.Fatalf("big view validation after apart: kind=%q err=%v", kind, err)
	}

	// 7. View withheld at startup (when DS is confirmed published and start budget is 0) responds SERVFAIL with Reply.View.
	s.slices.Store(0)
	s.restart(func() signerTuning {
		tun := s.tuning()
		tun.start = 0
		tun.inline = 2
		tun.slice = 1
		return tun
	}())
	var withheldEv []QueryLogEvent
	rWithheld := NewResponderWithOptions(ResponderOptions{
		Source:          s.Store,
		Logger:          &logs{},
		QueryLogEnabled: true,
		OnQueryLog:      func(ev QueryLogEvent) { withheldEv = append(withheldEv, ev) },
	})
	repW := rWithheld.Respond(buf, Query{
		Message:   askDO("www.example", dns.TypeA, 0).pack(t),
		Source:    netip.MustParseAddr("10.1.1.1"),
		Transport: TCP,
	})
	if repW.RCode != dns.RCodeServFail || repW.View != "internal" {
		t.Fatalf("withheld view reply: rcode=%v view=%q, want SERVFAIL and internal", repW.RCode, repW.View)
	}
	if len(withheldEv) != 1 || withheldEv[0].View != "internal" || withheldEv[0].Zone != "example" || withheldEv[0].RCode != dns.RCodeServFail {
		t.Fatalf("withheld view query log = %+v", withheldEv)
	}
	stW := s.Stats()
	if stW.Zones[StateWithheld] < 3 || stW.Zones[StateSigned] != 0 {
		t.Errorf("Stats while withheld = %+v, want >=3 withheld and 0 signed", stW.Zones)
	}
	s.signedSoon()

	// 8. Disable DNSSEC cleanly removes signatures from default zone AND all views without errors or leftover waits.
	s.step("example", store.DisableDNSSEC)
	s.step("example", store.ConfirmDSRemoved)
	s.pass(0)
	s.pass(49 * time.Hour)
	assertNoViewWaits("after DisableDNSSEC FinishDNSSEC")
	d, err = s.DNSSEC(defKey)
	must(t, err)
	if d.State != store.DNSSECUnsigned {
		t.Fatalf("expected DNSSECUnsigned after disable, got %s", d.State)
	}
	rAfter := NewResponderWithOptions(ResponderOptions{Source: s.Store, Logger: &logs{}})
	repUnsigned := rAfter.Respond(buf, Query{
		Message:   askDO("www.example", dns.TypeA, 0).pack(t),
		Source:    netip.MustParseAddr("10.1.1.1"),
		Transport: TCP,
	})
	if repUnsigned.View != "internal" || repUnsigned.RCode != dns.RCodeNoError || signedZone(repUnsigned.Zone) != nil {
		t.Fatalf("unsigned view after disable: view=%q rcode=%v signed=%v", repUnsigned.View, repUnsigned.RCode, signedZone(repUnsigned.Zone) != nil)
	}
}

func TestSignerAllViewsSignWithGatesDSAndFinish(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 1)
	origin := name(t, "example")
	defKey := store.ZoneKey(origin)
	bigKey := store.ZoneViewKey(origin, "big")

	addManyViewRecords := func(view string, count int) {
		t.Helper()
		items := make([]store.EditItem, 0, count)
		for i := range count {
			n, err := dns.ParseRelativeName(fmt.Sprintf("r%d", i), origin)
			must(t, err)
			set, err := dns.ParseRRset(n, dns.TypeA, 300, []string{"10.99.0.1"}, origin)
			must(t, err)
			items = append(items, store.EditItem{Key: store.RRsetViewKey(origin, view, n, dns.TypeA), Value: store.Value{RRset: &set}})
		}
		s.commit(items...)
	}

	s.addView("example", "big", store.ViewData{Priority: 10, Networks: []string{"10.99.0.0/16"}})
	addManyViewRecords("big", 30)

	// Default zone (~8 signatures) signs inline in a single slice (<= 20), while view "big" (~65+ signatures)
	// exceeds inline=20 and is left apart, stalling while slices == 0.
	tun := s.tuning()
	tun.inline = 20
	tun.slice = 20
	s.slices.Store(0)
	s.start(tun)

	confirmDS := func() error {
		d, err := s.DNSSEC(defKey)
		must(t, err)
		_, err = s.Change(t.Context(), store.DNSSECChange{
			Author: "ana",
			Source: store.SourceWeb,
			Zone:   defKey,
			Base:   d.Version,
			Action: store.ConfirmDS,
		})
		return err
	}

	// 1. EnableDNSSEC: default zone is signed with key1, but named view "big" is still apart/unsigned.
	s.step("example", store.EnableDNSSEC)
	defSZ, err := s.SecureZone(defKey)
	must(t, err)
	bigSZ, err := s.SecureZone(bigKey)
	must(t, err)
	k1 := &defSZ.DNSSEC.Keys[0]
	if !signsWith(defSZ.Served, k1) {
		t.Fatal("default zone should already be signed inline with key1")
	}
	if signsWith(bigSZ.Served, k1) {
		t.Fatal("view big should still be pending (apart) without key1")
	}

	// Advancing well past ZoneTTL must NOT start counting or expose DS while view "big" is unsigned.
	s.pass(2 * time.Hour)
	st, err := s.Status(defKey)
	must(t, err)
	if st.Step != StepWaitZone || !st.Until.IsZero() || len(st.DS) != 0 {
		t.Fatalf("EnableDNSSEC while view pending: step=%q until=%v ds=%d, want wait_zone_ttl, zero until, 0 DS", st.Step, st.Until, len(st.DS))
	}
	var we *WaitError
	if err := confirmDS(); !errors.As(err, &we) || !we.Until.IsZero() {
		t.Fatalf("ConfirmDS while view pending: err=%v, want *WaitError with zero Until", err)
	}

	// Once view "big" finishes signing apart, the wait starts counting, DS becomes visible after ZoneTTL, and ConfirmDS succeeds.
	s.signedSoon()
	s.pass(0)
	st, err = s.Status(defKey)
	must(t, err)
	if st.Step != StepWaitZone || st.Until.IsZero() {
		t.Fatalf("after view signed: step=%q until=%v, want wait_zone_ttl with non-zero until", st.Step, st.Until)
	}
	s.pass(time.Hour)
	st, err = s.Status(defKey)
	must(t, err)
	if st.Step != StepPublishDS || len(st.DS) != 1 {
		t.Fatalf("after ZoneTTL: step=%q ds=%d, want publish_ds and 1 DS", st.Step, len(st.DS))
	}
	must(t, confirmDS())

	// 2. RollDNSSECKey: default zone signs inline with key2, while view "big" remains signed only with key1 (apart).
	s.slices.Store(0)
	s.step("example", store.RollDNSSECKey)
	defSZ, err = s.SecureZone(defKey)
	must(t, err)
	bigSZ, err = s.SecureZone(bigKey)
	must(t, err)
	k2 := &defSZ.DNSSEC.Keys[0]
	if !signsWith(defSZ.Served, k2) {
		t.Fatal("default zone should already be signed inline with roll key2")
	}
	if signsWith(bigSZ.Served, k2) {
		t.Fatal("view big should still be pending without roll key2")
	}

	s.pass(2 * time.Hour)
	st, err = s.Status(defKey)
	must(t, err)
	if st.Step != StepWaitZone || !st.Until.IsZero() {
		t.Fatalf("RollDNSSECKey while view pending: step=%q until=%v, want wait_zone_ttl and zero until", st.Step, st.Until)
	}
	for _, ds := range st.DS {
		if ds.New {
			t.Fatalf("new roll DS exposed while view big is not signed with key2: %+v", st.DS)
		}
	}
	we = nil
	if err := confirmDS(); !errors.As(err, &we) || !we.Until.IsZero() {
		t.Fatalf("roll ConfirmDS while view pending: err=%v, want *WaitError with zero Until", err)
	}

	// Finish signing "big", wait ZoneTTL, and confirm roll DS -> enters StepWaitDS.
	s.signedSoon()
	s.pass(0)
	s.pass(time.Hour)
	must(t, confirmDS())

	// 3. FinishDNSSEC in StepWaitDS must wait until ALL views are signed with the new key.
	// Create a new large view "late" together with its 30 records in one commit while slices == 0
	// so it enters apart/withheld from the start (never signed with key2).
	s.slices.Store(0)
	lateData, err := store.EncodeViewData(store.ViewData{Priority: 20, Networks: []string{"10.100.0.0/16"}})
	must(t, err)
	lateItems := make([]store.EditItem, 0, 31)
	lateItems = append(lateItems, store.EditItem{
		Key:   store.ZoneViewKey(origin, "late"),
		Value: store.Value{Data: lateData},
	})
	for i := range 30 {
		n, err := dns.ParseRelativeName(fmt.Sprintf("l%d", i), origin)
		must(t, err)
		set, err := dns.ParseRRset(n, dns.TypeA, 300, []string{"10.100.0.1"}, origin)
		must(t, err)
		lateItems = append(lateItems, store.EditItem{
			Key:   store.RRsetViewKey(origin, "late", n, dns.TypeA),
			Value: store.Value{RRset: &set},
		})
	}
	s.commit(lateItems...)
	lateSZ, err := s.SecureZone(store.ZoneViewKey(origin, "late"))
	must(t, err)
	if !isWithheld(lateSZ.Served) || signsWith(lateSZ.Served, k2) {
		t.Fatalf("view late should be withheld/apart without key2: withheld=%v signedWithK2=%v", isWithheld(lateSZ.Served), signsWith(lateSZ.Served, k2))
	}

	// Advance far past DS TTL (24h): FinishDNSSEC must NOT run while view "late" lacks key2.
	s.pass(48 * time.Hour)
	d, err := s.DNSSEC(defKey)
	must(t, err)
	if d.State != store.DNSSECRolling || len(d.Keys) != 2 {
		t.Fatalf("FinishDNSSEC ran prematurely while view late lacked key2: state=%s keys=%d", d.State, len(d.Keys))
	}

	// Once view "late" finishes signing with key2, tend immediately finishes the roll.
	s.signedSoon()
	s.pass(0)
	d, err = s.DNSSEC(defKey)
	must(t, err)
	if d.State != store.DNSSECActive || len(d.Keys) != 1 {
		t.Fatalf("expected roll to finish once all views signed with key2: state=%s keys=%d", d.State, len(d.Keys))
	}
}

func TestSignerWaitsOfNamedViewRememberedTTL(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 1)
	origin := name(t, "example")
	defKey := store.ZoneKey(origin)
	euKey := store.ZoneViewKey(origin, "eu")

	s.addView("example", "eu", store.ViewData{Priority: 10, Networks: []string{"203.0.113.0/24"}})
	s.setViewTTL("example", "eu", "www", dns.TypeA, 300, "203.0.113.1")
	s.start(s.tuning())

	// 1. StepPublishDS: EnableDNSSEC records ZoneTTL=300s; then view "eu" raises and lowers a TTL
	// so RememberedTTL(euKey) == 2h while RememberedTTL(defKey) == 0.
	s.step("example", store.EnableDNSSEC)
	s.setViewTTL("example", "eu", "cached", dns.TypeA, 7200, "203.0.113.9")
	s.setViewTTL("example", "eu", "cached", dns.TypeA, 300, "203.0.113.9")
	if remDef, _ := s.RememberedTTL(defKey); remDef != 0 {
		t.Fatalf("expected default RememberedTTL == 0, got %v", remDef)
	}
	if remEU, _ := s.RememberedTTL(euKey); remEU != 2*time.Hour {
		t.Fatalf("expected view eu RememberedTTL == 2h, got %v", remEU)
	}
	s.pass(10 * time.Minute)
	st, err := s.Status(defKey)
	must(t, err)
	if st.Step != StepWaitZone || len(st.DS) != 0 || st.Left <= time.Hour {
		t.Fatalf("StepPublishDS should honor view RememberedTTL: step=%q ds=%d left=%v", st.Step, len(st.DS), st.Left)
	}
	s.pass(2 * time.Hour)
	st, err = s.Status(defKey)
	must(t, err)
	if st.Step != StepPublishDS || len(st.DS) != 1 {
		t.Fatalf("after view RememberedTTL elapsed: step=%q ds=%d, want publish_ds and 1 DS", st.Step, len(st.DS))
	}
	s.step("example", store.ConfirmDS)

	// 2. StepReplaceDS: RollDNSSECKey records ZoneTTL=300s; then view "eu" raises and lowers a TTL to 2h.
	s.step("example", store.RollDNSSECKey)
	s.setViewTTL("example", "eu", "cached", dns.TypeA, 7200, "203.0.113.10")
	s.setViewTTL("example", "eu", "cached", dns.TypeA, 300, "203.0.113.10")
	if remDef, _ := s.RememberedTTL(defKey); remDef != 0 {
		t.Fatalf("expected default RememberedTTL == 0 during roll, got %v", remDef)
	}
	s.pass(10 * time.Minute)
	st, err = s.Status(defKey)
	must(t, err)
	if st.Step != StepWaitZone || st.Left <= time.Hour {
		t.Fatalf("StepReplaceDS should honor view RememberedTTL: step=%q left=%v", st.Step, st.Left)
	}
	for _, ds := range st.DS {
		if ds.New {
			t.Fatalf("new DS exposed before view RememberedTTL elapsed: %+v", st.DS)
		}
	}
	s.pass(2 * time.Hour)
	st, err = s.Status(defKey)
	must(t, err)
	if st.Step != StepReplaceDS {
		t.Fatalf("after roll view RememberedTTL elapsed: step=%q, want replace_ds", st.Step)
	}
}

type brokenNilZoneViewSource struct {
	*store.Store
	zone dns.Name
}

func (b brokenNilZoneViewSource) ServedSnapshot() store.ServedSnapshot {
	snap := b.Store.ServedSnapshot()
	if views := snap.Views(b.zone); len(views) > 0 {
		views[0].Zone = nil
	}
	return snap
}

func TestResponderViewNilZoneServFail(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 0)
	s.set("example", "www", dns.TypeA, "192.0.2.1")
	s.addView("example", "broken", store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	s.setView("example", "broken", "www", dns.TypeA, "10.0.0.1")

	origin := name(t, "example")
	defZone := s.Zones().Find(origin, dns.TypeSOA)
	if defZone == nil {
		t.Fatal("default zone not found")
	}

	var events []QueryLogEvent
	logOut := &logs{}
	r := NewResponderWithOptions(ResponderOptions{
		Source:          brokenNilZoneViewSource{Store: s.Store, zone: origin},
		Logger:          logOut,
		QueryLogEnabled: true,
		OnQueryLog:      func(ev QueryLogEvent) { events = append(events, ev) },
	})

	buf := make([]byte, dns.MaxMessageLen)
	rep := r.Respond(buf, Query{
		Message:   ask("www.example", dns.TypeA).pack(t),
		Source:    netip.MustParseAddr("10.1.2.3"),
		Transport: UDP,
	})
	if rep.RCode != dns.RCodeServFail {
		t.Errorf("RCode = %v, want SERVFAIL", rep.RCode)
	}
	if rep.View != "broken" {
		t.Errorf("Reply.View = %q, want %q", rep.View, "broken")
	}
	if rep.Zone != defZone {
		t.Errorf("Reply.Zone = %p, want defZone %p", rep.Zone, defZone)
	}
	if len(events) != 1 || events[0].View != "broken" || events[0].Zone != "example" || events[0].RCode != dns.RCodeServFail {
		t.Errorf("QueryLogEvents = %+v, want single SERVFAIL event for view broken on example", events)
	}
	logOut.mu.Lock()
	lines := append([]string(nil), logOut.lines...)
	logOut.mu.Unlock()
	for _, line := range lines {
		if strings.Contains(line, "panic") {
			t.Fatalf("unexpected panic logged: %s", line)
		}
	}
}

func TestSignerStatusNamedViewKey(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 1)
	origin := name(t, "example")
	defKey := store.ZoneKey(origin)
	viewKey := store.ZoneViewKey(origin, "internal")

	s.addView("example", "internal", store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	s.setView("example", "internal", "www", dns.TypeA, "10.0.0.1")
	s.start(s.tuning())

	// 1. StepWaitZone (leftAt): Status on named view key must read default-zone waits.
	s.step("example", store.EnableDNSSEC)
	s.pass(0)
	s.pass(2 * time.Minute)
	stDef, err := s.Status(defKey)
	must(t, err)
	stView, err := s.Status(viewKey)
	must(t, err)
	if stView.Step != StepWaitZone || stView.Left != stDef.Left || stView.Left >= 5*time.Minute {
		t.Fatalf("Status(viewKey) in StepWaitZone = (step=%q left=%v), default = (step=%q left=%v)", stView.Step, stView.Left, stDef.Step, stDef.Left)
	}

	// 2. StepWaitDS (leftOfDSAt): Status on named view key must read default-zone DS waits.
	s.pass(10 * time.Minute)
	s.step("example", store.ConfirmDS)
	s.step("example", store.RollDNSSECKey)
	s.pass(0)
	s.pass(10 * time.Minute)
	s.step("example", store.ConfirmDS)
	s.pass(0)
	s.pass(12 * time.Hour)
	stDef, err = s.Status(defKey)
	must(t, err)
	stView, err = s.Status(viewKey)
	must(t, err)
	if stView.Step != StepWaitDS || stView.Left != stDef.Left || stView.Left >= 24*time.Hour {
		t.Fatalf("Status(viewKey) in StepWaitDS = (step=%q left=%v), default = (step=%q left=%v)", stView.Step, stView.Left, stDef.Step, stDef.Left)
	}
}

// noViewSourceStore wraps a ZoneStore without implementing ViewSource, exercising the !hasSnap
// fallback paths in Signer.servedSnapshot, findServed, and eachServed.
type noViewSourceStore struct {
	ZoneStore
	mu        sync.Mutex
	notSigned []store.NotSigned
}

func (n *noViewSourceStore) NotSigned() []store.NotSigned {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.notSigned != nil {
		return append([]store.NotSigned(nil), n.notSigned...)
	}
	return n.ZoneStore.NotSigned()
}

func TestSignerFallbackWithoutViewSourceAndViewLogFields(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 1)
	origin := name(t, "example")
	viewKey := store.ZoneViewKey(origin, "internal")
	missingViewKey := store.ZoneViewKey(origin, "missing")

	s.addView("example", "internal", store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	s.setView("example", "internal", "www", dns.TypeA, "10.0.0.1")

	wrapped := &noViewSourceStore{ZoneStore: s.Store}
	if _, ok := any(wrapped).(ViewSource); ok {
		t.Fatal("noViewSourceStore must not implement ViewSource")
	}

	logOut := &logs{}
	signer := newSigner(SignerOptions{Store: wrapped, Logger: logOut}, s.tuning())
	must(t, signer.Start(t.Context()))
	t.Cleanup(func() { must(t, signer.Shutdown(context.Background())) })
	s.Signer = signer
	s.log = logOut

	s.step("example", store.EnableDNSSEC)

	// Stats uses eachServed with !hasSnap and counts both default zone and named view.
	stats := signer.Stats()
	if stats.Zones[StateSigned] != 2 {
		t.Fatalf("Stats without ViewSource: StateSigned=%d, want 2 (%+v)", stats.Zones[StateSigned], stats.Zones)
	}

	// Simulate signing failure on named view and a nonexistent view: exercises findServed (!hasSnap)
	// and zoneLogFields with k.View != "".
	wrapped.mu.Lock()
	wrapped.notSigned = []store.NotSigned{
		{Zone: viewKey, Err: errors.New("simulated view signing error")},
		{Zone: missingViewKey, Err: errors.New("simulated missing view error")},
	}
	wrapped.mu.Unlock()
	signer.report()

	if !s.logged("a zone is not signed as it should be", "zone=", "example", "view=", "internal", "outdated", "simulated view signing error") {
		t.Errorf("expected named view signing failure log with view=internal: %v", logOut.lines)
	}
	if !s.logged("a zone is not signed as it should be", "zone=", "example", "view=", "missing", "unsigned") {
		t.Errorf("expected missing view signing failure log with view=missing: %v", logOut.lines)
	}

	// Clear simulated failures and report recovery: exercises findServed (!hasSnap) and recovery log with view=internal.
	wrapped.mu.Lock()
	wrapped.notSigned = nil
	wrapped.mu.Unlock()
	signer.report()

	if !s.logged("a zone is signed as it should be", "zone=", "example", "view=", "internal") {
		t.Errorf("expected named view recovery log with view=internal: %v", logOut.lines)
	}

	// Also verify findServed returns nil for a missing view when hasSnap == true.
	snap := s.ServedSnapshot()
	if got := findServed(snap.Zones, snap, true, s.SecureZones(), missingViewKey); got != nil {
		t.Errorf("findServed(hasSnap=true, missing) = %v, want nil", got)
	}
}
