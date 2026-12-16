package server

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// clock is a time that only goes on when told.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestLimiter(rate int, exempt ...netip.Prefix) (*limiter, *clock) {
	return newTestLimits(rate, 0, exempt...)
}

func newTestLimits(equal, all int, exempt ...netip.Prefix) (*limiter, *clock) {
	c := &clock{time.Unix(1_800_000_000, 0)}
	return newLimiter(equal, all, exempt, c.now), c
}

// count sends n answers and returns how many had each verdict.
func count(l *limiter, n int, source string, r Reply) (got [3]int) {
	for range n {
		got[l.check(netip.MustParseAddr(source), &r)]++
	}
	return got
}

func TestLimiter(t *testing.T) {
	zone := zoneOf(t, "example", apex)
	www := Reply{Zone: zone, Name: name(t, "www.example")}

	l, c := newTestLimiter(20)
	step := func(what string, n int, source string, r Reply, want [3]int) {
		t.Helper()
		if got := count(l, n, source, r); got != want {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	step("up to the limit", 20, "192.0.2.1", www, [3]int{20, 0, 0})
	step("over it", 7, "192.0.2.1", www, [3]int{0, 4, 3})
	step("the same network", 1, "192.0.2.200", www, [3]int{0, 0, 1})
	step("another network", 20, "192.0.3.1", www, [3]int{20, 0, 0})
	step("another name", 20, "192.0.2.1", Reply{Zone: zone, Name: name(t, "ftp.example")}, [3]int{20, 0, 0})
	step("another code", 20, "192.0.2.1", Reply{Zone: zone, Name: www.Name, RCode: dns.RCodeNXDomain}, [3]int{20, 0, 0})
	step("the name in other letters", 2, "192.0.2.1", Reply{Zone: zone, Name: name(t, "wWw.EXAMPLE")}, [3]int{0, 1, 1})
	step("only a code", 22, "192.0.2.1", Reply{RCode: dns.RCodeRefused}, [3]int{20, 1, 1})
	c.t = c.t.Add(500 * time.Millisecond)
	step("half a second later", 12, "192.0.2.1", www, [3]int{10, 1, 1})
	c.t = c.t.Add(time.Hour)
	step("an hour later", 22, "192.0.2.1", www, [3]int{20, 1, 1})
	c.t = c.t.Add(-time.Minute)
	step("the clock goes back", 2, "192.0.2.1", www, [3]int{0, 1, 1})

	step("IPv6", 20, "2001:db8:0:1::1", www, [3]int{20, 0, 0})
	step("IPv6, same /56", 2, "2001:db8:0:ff:1::", www, [3]int{0, 1, 1})
	step("IPv6, next /56", 20, "2001:db8:0:100::1", www, [3]int{20, 0, 0})

	if tr, dr := l.truncated.Load(), l.dropped.Load(); tr != 10 || dr != 10 {
		t.Errorf("%d with TC and %d not sent", tr, dr)
	}

	for _, rate := range []int{1, 3, 7, 1001} {
		l, c = newTestLimiter(rate)
		for range 3 {
			step(fmt.Sprintf("limit of %d", rate), rate+2, "192.0.2.1", www, [3]int{rate, 1, 1})
			c.t = c.t.Add(time.Second)
		}
	}
	l, _ = newTestLimiter(0)
	step("no limit", 100, "192.0.2.1", www, [3]int{100, 0, 0})

	l, _ = newTestLimiter(1, netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("::ffff:198.51.100.0/120"))
	for source, want := range map[string]int{"192.0.2.1": 9, "2001:db8:9::1": 9, "198.51.100.9": 9, "192.0.2.128": 1, "2001:db9::1": 1} {
		if got := count(l, 9, source, www); got[pass] != want {
			t.Errorf("%s: %v, want %d", source, got, want)
		}
	}
}

// TestLimiterNetwork has a flood to one network with 2000 names, none of which comes near the limit
// of equal answers.
func TestLimiterNetwork(t *testing.T) {
	names := make([]Reply, 2000)
	for i := range names {
		names[i].Name = name(t, fmt.Sprintf("name-%d.example", i))
		if i%3 == 0 { // errors count too
			names[i].RCode = dns.RCodeNXDomain
		}
	}
	ask := func(l *limiter, n int, sources ...string) (got [3]int) {
		for i := range n {
			got[l.check(netip.MustParseAddr(sources[i%len(sources)]), &names[i%len(names)])]++
		}
		return got
	}
	l, c := newTestLimits(20, 200, netip.MustParsePrefix("198.51.100.0/24"))
	for _, tt := range []struct {
		what    string
		n       int
		want    [3]int
		sources []string
	}{
		{"a whole network", 10_000, [3]int{200, 4900, 4900}, []string{"192.0.2.1", "192.0.2.77", "192.0.2.255"}},
		{"the next one", 200, [3]int{200, 0, 0}, []string{"192.0.3.1"}},
		{"IPv6", 1000, [3]int{200, 400, 400}, []string{"2001:db8::1", "2001:db8:0:ff::1"}},
		{"the next /56", 200, [3]int{200, 0, 0}, []string{"2001:db8:0:100::"}},
		{"exempt", 10_000, [3]int{10_000, 0, 0}, []string{"198.51.100.1"}},
	} {
		if got := ask(l, tt.n, tt.sources...); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.what, got, tt.want)
		}
	}
	if tr, dr := l.truncated.Load(), l.dropped.Load(); tr != 5300 || dr != 5300 {
		t.Errorf("%d with TC and %d not sent", tr, dr)
	}
	full := 0
	for range 100 { // 10 seconds
		c.t = c.t.Add(100 * time.Millisecond)
		full += ask(l, 500, "192.0.2.1")[pass]
	}
	if full != 2000 {
		t.Errorf("%d whole answers in 10 seconds", full)
	}
	if n := testing.AllocsPerRun(100, func() { l.check(netip.AddrFrom4([4]byte{192, 0, 2, 1}), &names[1]) }); n > 0 {
		t.Errorf("%v allocations for each answer", n)
	}

	// Only what the first limit lets pass counts for the second one, with the errors too.
	l, _ = newTestLimits(20, 200)
	if got := count(l, 1000, "192.0.2.1", Reply{RCode: dns.RCodeRefused}); got != [3]int{20, 490, 490} {
		t.Errorf("one answer: %v", got)
	}
	if got := ask(l, 182, "192.0.2.1"); got != [3]int{180, 1, 1} {
		t.Errorf("the others after it: %v", got)
	}
	l, _ = newTestLimits(20, 0)
	if got := ask(l, 2000, "192.0.2.1"); got != [3]int{2000, 0, 0} {
		t.Errorf("no limit: %v", got)
	}
}

// TestSources has the same client with an address in different forms.
func TestSources(t *testing.T) {
	for _, tt := range []struct {
		address, conns, answers string
	}{
		{"192.0.2.130", "192.0.2.130/32", "192.0.2.0/24"},
		{"::ffff:192.0.2.130", "192.0.2.130/32", "192.0.2.0/24"},
		{"2001:db8:1:2ff::1", "2001:db8:1:200::/56", "2001:db8:1:200::/56"},
		{"fe80::1%eth0", "fe80::/56", "fe80::/56"},
	} {
		a := plainAddr(netip.MustParseAddr(tt.address))
		if got := connSource(a).String(); got != tt.conns {
			t.Errorf("connections of %s: %s", tt.address, got)
		}
		if got := sourceNetwork(a, 24).String(); got != tt.answers {
			t.Errorf("answers to %s: %s", tt.address, got)
		}
	}
}

// TestLimiterFlood has forged sources, all different, many more than the table holds. It does not
// grow, a source that is at its limit stays there, and those that ask little are not limited.
func TestLimiterFlood(t *testing.T) {
	l, c := newTestLimiter(20)
	if size := unsafe.Sizeof(limitSet{}) * limitSets; size > 2<<20 { // of each of the two
		t.Errorf("the table has %d bytes", size)
	}
	l.equal.sets = l.equal.sets[:128] // fewer, to fill them many times
	r := Reply{Zone: zoneOf(t, "example", apex), Name: name(t, "www.example")}
	count(l, 20, "192.0.2.1", r)
	random := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // the same sources in each run
	limited := 0
	const flood = 20 * 128 * limitWays
	for i := range flood { // in the time of half an answer
		source := netip.AddrFrom16([16]byte{0x20, 1, byte(random.Uint32()), byte(random.Uint32()), byte(random.Uint32()), byte(random.Uint32())}) //nolint:gosec // any byte
		if l.check(source, &r) != pass {
			limited++
		}
		if i%100 == 0 {
			if got := count(l, 2, "192.0.2.1", r); got[pass] != 0 {
				t.Fatalf("after %d sources, the first one has answers again: %v", i, got)
			}
		}
		c.t = c.t.Add(25 * time.Millisecond / flood)
	}
	if limited > 0 {
		t.Errorf("%d of the sources were limited", limited)
	}
	if n := testing.AllocsPerRun(100, func() { l.check(netip.AddrFrom4([4]byte{192, 0, 2, 1}), &r) }); n > 0 {
		t.Errorf("%v allocations for each answer", n)
	}
}

// TestLimiterKeys asks for random names, in random letters, in every way that leads to each response
// code. No way gives a network more than one key, so the limit holds.
func TestLimiterKeys(t *testing.T) {
	l, _ := newTestLimiter(20)
	random := rand.New(rand.NewPCG(3, 4)) //nolint:gosec // the same names in each run
	label := func() string {
		b := make([]byte, 12)
		for i := range b {
			b[i] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"[random.IntN(52)]
		}
		return string(b)
	}
	letters := func(s string) string { // the same name, in random letters
		b := []byte(s)
		for i, c := range b {
			if 'a' <= c && c <= 'z' && random.IntN(2) == 0 {
				b[i] = c - 'a' + 'A'
			}
		}
		return string(b)
	}
	zones, _ := newResponder(testZones(t))
	empty, _ := newResponder(source(func() *dns.Zones { return nil }))
	for what, tt := range map[string]struct {
		r     *Responder
		rcode dns.RCode
		ask   func() *message
		cut   func([]byte) []byte
	}{
		"name that exists":     {zones, dns.RCodeNoError, func() *message { return ask(letters("www.example"), dns.TypeA) }, nil},
		"no data":              {zones, dns.RCodeNoError, func() *message { return ask(letters("www.example"), dns.TypeMX) }, nil},
		"alias":                {zones, dns.RCodeNoError, func() *message { return ask(letters("alias.example"), dns.TypeA) }, nil},
		"wildcard":             {zones, dns.RCodeNoError, func() *message { return ask(label()+letters(".example"), dns.TypeTXT) }, nil},
		"below a delegation":   {zones, dns.RCodeNoError, func() *message { return ask(label()+letters(".sub.example"), dns.TypeA) }, nil},
		"name that is missing": {zones, dns.RCodeNXDomain, func() *message { return ask(label()+letters(".a.b.c.example"), dns.TypeA) }, nil},
		"zone not here":        {zones, dns.RCodeRefused, func() *message { return ask(label()+".test", dns.TypeA) }, nil},
		"AXFR":                 {zones, dns.RCodeRefused, func() *message { return ask(label()+".example", dns.TypeAXFR) }, nil},
		"IXFR":                 {zones, dns.RCodeRefused, func() *message { return ask(label()+".example", dns.TypeIXFR) }, nil},
		"class": {zones, dns.RCodeRefused, func() *message {
			m := ask(label()+".example", dns.TypeA)
			m.class = dns.ClassCH
			return m
		}, nil},
		"zone without SOA": {zones, dns.RCodeServFail, func() *message { return ask(label()+".nosoa.example", dns.TypeA) }, nil},
		"no first copy":    {empty, dns.RCodeServFail, func() *message { return ask(label()+".example", dns.TypeA) }, nil},
		"malformed": {zones, dns.RCodeFormErr, func() *message { return ask(label()+".example", dns.TypeA) },
			func(b []byte) []byte { return append(b, 0) }},
		"operation": {zones, dns.RCodeNotImp, func() *message {
			m := ask(label()+".example", dns.TypeSOA)
			m.header.Opcode = 4
			return m
		}, nil},
		"EDNS version": {zones, dns.RCodeBadVers, func() *message {
			m := ask(label()+".example", dns.TypeA)
			m.edns = &dns.EDNS{Version: 1}
			return m
		}, nil},
	} {
		keys := map[uint64]bool{}
		for range 200 {
			msg := tt.ask().pack(t)
			if tt.cut != nil {
				msg = tt.cut(msg)
			}
			reply := respond(t, tt.r, msg, UDP)
			if reply.RCode != tt.rcode {
				t.Fatalf("%s: %s, want %s", what, reply.RCode, tt.rcode)
			}
			keys[l.key(netip.MustParseAddr("192.0.2.1"), &reply)] = true
		}
		if len(keys) != 1 {
			t.Errorf("%s: %d keys", what, len(keys))
		}
	}
}

func TestLimiterConcurrent(t *testing.T) {
	l, _ := newTestLimiter(20)
	r := Reply{Zone: zoneOf(t, "example", apex), Name: name(t, "www.example")}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var total [3]int
	for range 8 {
		wg.Go(func() {
			got := count(l, 25, "192.0.2.1", r)
			mu.Lock()
			defer mu.Unlock()
			for i, n := range got {
				total[i] += n
			}
		})
	}
	wg.Wait()
	if total != [3]int{20, 90, 90} {
		t.Errorf("%v", total)
	}
}

func TestLimiterTSIGCost(t *testing.T) {
	if got := tsigCost(0); got != 1 {
		t.Fatalf("tsigCost(0) = %d, want 1", got)
	}
	if got := tsigCost(148); got != 2 {
		t.Fatalf("tsigCost(148) = %d, want 2", got)
	}
	if got := tsigCost(1232); got != 4 {
		t.Fatalf("tsigCost(1232) = %d, want 4", got)
	}
	if got := tsigCost(65535); got != 129 {
		t.Fatalf("tsigCost(65535) = %d, want 129", got)
	}

	// Equal-answer limit of 20/s: 148 B TSIG requests cost 2 units each -> 10 pass.
	l, _ := newTestLimits(20, 200)
	smallTSIG := Reply{RCode: dns.RCodeNotAuth, tsigBytes: 148}
	if got := count(l, 12, "192.0.2.1", smallTSIG); got != [3]int{10, 1, 1} {
		t.Errorf("148 B TSIG equal limit: %v, want [10 1 1]", got)
	}

	// 1232 B TSIG requests cost 4 units each -> 5 pass per equal key.
	l, _ = newTestLimits(20, 200)
	largeTSIG := Reply{RCode: dns.RCodeNotAuth, tsigBytes: 1232}
	if got := count(l, 7, "192.0.2.1", largeTSIG); got != [3]int{5, 1, 1} {
		t.Errorf("1232 B TSIG equal limit: %v, want [5 1 1]", got)
	}

	// Network-wide limit of 200/s with distinct names: 1232 B TSIG costs 4 units -> 50 pass.
	l, _ = newTestLimits(20, 200)
	var netGot [3]int
	for i := range 52 {
		r := Reply{Name: name(t, fmt.Sprintf("n%d.example", i)), tsigBytes: 1232}
		netGot[l.check(netip.MustParseAddr("192.0.2.1"), &r)]++
	}
	if netGot != [3]int{50, 1, 1} {
		t.Errorf("1232 B TSIG network limit: %v, want [50 1 1]", netGot)
	}

	// Zero allocations on the TSIG rate-limit path as well.
	if n := testing.AllocsPerRun(100, func() {
		l.check(netip.AddrFrom4([4]byte{192, 0, 2, 1}), &largeTSIG)
	}); n > 0 {
		t.Errorf("%v allocations for TSIG rate check", n)
	}
}
