package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

type f17StaticSource struct{ z *dns.Zones }

func (s f17StaticSource) Zones() *dns.Zones { return s.z }

func f17MakeRRset(t *testing.T, origin dns.Name, owner string, typ dns.Type, texts ...string) dns.RRset {
	t.Helper()
	name := f16MustName(t, owner)
	var datas [][]byte
	for _, txt := range texts {
		d, err := dns.ParseData(typ, txt, origin)
		must(t, err)
		datas = append(datas, d)
	}
	set, err := dns.NewRRset(name, typ, 300, datas)
	must(t, err)
	return set
}

func f17PlainQuery(t *testing.T, name string, typ dns.Type) []byte {
	t.Helper()
	var b dns.Builder
	b.Reset(make([]byte, dns.MaxMessageLen), dns.Header{ID: 0x4217, RecursionDesired: true})
	must(t, b.AddQuestion(dns.Question{Name: f16MustName(t, name), Type: typ, Class: dns.ClassIN}))
	raw, err := b.Finish()
	must(t, err)
	return slices.Clone(raw)
}

func f17ExchangeUDP(t *testing.T, addr netip.AddrPort, q []byte) []byte {
	t.Helper()
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
	must(t, err)
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = c.Write(q)
	must(t, err)
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	must(t, err)
	return buf[:n]
}

func TestF17OperationalCounters(t *testing.T) {
	origin := f16MustName(t, "example.net.")
	soa := f17MakeRRset(t, origin, "example.net.", dns.TypeSOA, "ns1.example.net. hostmaster.example.net. 1 3600 600 86400 300")
	nsApex := f17MakeRRset(t, origin, "example.net.", dns.TypeNS, "ns1.example.net.")
	nsDeleg := f17MakeRRset(t, origin, "sub.example.net.", dns.TypeNS, "ns1.other.test.")
	var txts []string
	for i := range 12 {
		txts = append(txts, `"payload-chunk-`+string(rune('a'+i))+`-0123456789abcdefghijklmnopqrstuvwxyz0123456789"`)
	}
	bigTXT := f17MakeRRset(t, origin, "big.example.net.", dns.TypeTXT, txts...)

	zone, probs := dns.NewZone(origin, []dns.RRset{soa, nsApex, nsDeleg, bigTXT})
	for _, p := range probs {
		if !p.Warning {
			t.Fatalf("zone problem: %v", p)
		}
	}
	if zone.NumRecords() != 15 {
		t.Fatalf("NumRecords = %d, want 15", zone.NumRecords())
	}
	if zone.EstimatedBytes() <= 0 {
		t.Fatalf("EstimatedBytes = %d, want > 0", zone.EstimatedBytes())
	}
	zones := dns.NewZones([]*dns.Zone{zone})

	var mu sync.Mutex
	var dnstapCaptured []QueryLogEvent
	r := NewResponderWithOptions(ResponderOptions{
		Source:            f17StaticSource{zones},
		QueryLogEnabled:   true,
		CaptureDNSTAPWire: true,
		OnQueryLog: func(ev QueryLogEvent) {
			mu.Lock()
			dnstapCaptured = append(dnstapCaptured, ev)
			mu.Unlock()
		},
	})

	ctx := context.Background()
	var ln *Listener
	var err error
	for range 10 {
		ln, err = Listen(ctx, Options{
			Address: "127.0.0.1:0",
			Handler: r.Respond,
		})
		if err == nil {
			break
		}
	}
	must(t, err)
	defer func() { _ = ln.Shutdown(ctx) }()

	addr := ln.Addrs()[0]

	// 1. Delegation query -> AA=0 -> AnswersWithoutAA++
	delegQ := f17PlainQuery(t, "www.sub.example.net.", dns.TypeA)
	delegResp := f17ExchangeUDP(t, addr, delegQ)
	if delegResp[2]&0x04 != 0 {
		t.Fatalf("delegation reply had AA=1, want AA=0")
	}

	// 2. Oversized non-EDNS UDP query -> TC=1 -> ResponsesTruncated++
	bigQ := f17PlainQuery(t, "big.example.net.", dns.TypeTXT)
	bigResp := f17ExchangeUDP(t, addr, bigQ)
	if bigResp[2]&0x02 == 0 {
		t.Fatalf("oversized UDP reply had TC=0, want TC=1")
	}

	mu.Lock()
	captured := slices.Clone(dnstapCaptured)
	mu.Unlock()
	if len(captured) < 2 {
		t.Fatalf("captured %d query log events, want >= 2", len(captured))
	}
	for i, ev := range captured {
		if len(ev.QueryWire) == 0 || len(ev.ResponseWire) == 0 || ev.QueryTime.IsZero() || ev.ResponseTime.IsZero() {
			t.Fatalf("event %d missing DNSTAP wire/time fields: %+v", i, ev)
		}
	}

	var st Stats
	deadline := time.Now().Add(2 * time.Second)
	for {
		st = ln.Stats()
		if st.AnswersWithoutAA >= 1 && st.ResponsesTruncated >= 1 {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st.AnswersWithoutAA < 1 {
		t.Errorf("AnswersWithoutAA = %d, want >= 1", st.AnswersWithoutAA)
	}
	if st.ResponsesTruncated < 1 {
		t.Errorf("ResponsesTruncated = %d, want >= 1", st.ResponsesTruncated)
	}

	// 3. Also verify DoH and DoH/H3 delegation responses record AnswersWithoutAA in DoHStats.
	if _, _, ok := r.RespondDoH(ctx, netip.MustParseAddr("192.0.2.50"), 44321, delegQ); !ok {
		t.Fatal("RespondDoH returned !ok")
	}
	if _, _, ok := r.RespondDoHHTTP3(ctx, netip.MustParseAddr("192.0.2.50"), 44322, delegQ); !ok {
		t.Fatal("RespondDoHHTTP3 returned !ok")
	}
	dohStats := r.DoHStats()
	if dohStats.AnswersWithoutAA < 2 {
		t.Errorf("DoHStats.AnswersWithoutAA = %d, want >= 2", dohStats.AnswersWithoutAA)
	}
	if msgFlagsByte(nil) != 0x04 {
		t.Errorf("msgFlagsByte(nil) = %#x, want 0x04", msgFlagsByte(nil))
	}
}

type failingDatagrams struct {
	readErrs  int
	writeErrs int
	readCalls int
}

func (f *failingDatagrams) ReadMsgUDPAddrPort(b, oob []byte) (int, int, int, netip.AddrPort, error) {
	f.readCalls++
	if f.readCalls <= f.readErrs {
		return 0, 0, 0, netip.AddrPort{}, errors.New("simulated rx error")
	}
	return 0, 0, 0, netip.AddrPort{}, errors.New("stop")
}

func (f *failingDatagrams) WriteMsgUDPAddrPort(b, oob []byte, addr netip.AddrPort) (int, int, error) {
	f.writeErrs++
	return 0, 0, errors.New("simulated tx error")
}

func TestF17SocketErrorCountersAndMergeStats(t *testing.T) {
	l := &Listener{
		tuning:  tuning{now: time.Now, sleep: func(time.Duration, <-chan struct{}) bool { return false }},
		closing: make(chan struct{}),
		limiter: newLimiter(0, 0, nil, time.Now),
	}
	tl := l.newTally(UDP)
	fd := &failingDatagrams{readErrs: 1}
	l.readUDP(fd, tl)
	if tl.rxErrors.Load() != 1 {
		t.Fatalf("rxErrors = %d, want 1", tl.rxErrors.Load())
	}
	rep := Reply{Message: []byte{0, 1, 0x84, 0, 0, 0, 0, 0, 0, 0, 0, 0}, Type: dns.TypeA, RCode: dns.RCodeNoError}
	l.sendUDPReply(fd, nil, netip.MustParseAddrPort("127.0.0.1:5300"), netip.MustParseAddr("127.0.0.1"), rep, make([]byte, MaxUDPSize), time.Now(), tl, false)
	if tl.txErrors.Load() != 1 {
		t.Fatalf("txErrors = %d, want 1", tl.txErrors.Load())
	}

	m := MergeStats(
		Stats{AnswersWithoutAA: 2, ResponsesTruncated: 3, SocketRXErrors: 4, SocketTXErrors: 5},
		Stats{AnswersWithoutAA: 1, ResponsesTruncated: 2, SocketRXErrors: 1, SocketTXErrors: 2},
	)
	if m.AnswersWithoutAA != 3 || m.ResponsesTruncated != 5 || m.SocketRXErrors != 5 || m.SocketTXErrors != 7 {
		t.Fatalf("MergeStats F17 counters mismatch: %+v", m)
	}
}
