package server

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// counts returns what Stats has, by the label of each counter, and sees that the times have as many
// answers.
func counts(t *testing.T, s Stats) map[string]uint64 {
	t.Helper()
	got := map[string]uint64{}
	var total [transports]uint64
	for _, a := range s.Answers {
		label := fmt.Sprintf("%s %s %s", a.Transport, a.Type, a.RCode)
		if got[label] != 0 {
			t.Errorf("%s: two counters", label)
		}
		got[label] = a.Count
		total[a.Transport] += a.Count
	}
	for transport, want := range total {
		var n uint64
		for _, c := range s.Times[transport].Counts {
			n += c
		}
		if n != want {
			t.Errorf("%s: %d times of %d answers", Transport(transport), n, want)
		}
	}
	return got
}

// TestAnswerCounts has many clients at the same time, over both transports, each one counting what it
// receives. The counters have to say the same.
func TestAnswerCounts(t *testing.T) {
	notify, version, two := ask("www.example", dns.TypeSOA), ask("www.example", dns.TypeA), ask("www.example", dns.TypeA).pack(t)
	notify.header.Opcode = dns.OpcodeNotify
	version.edns = &dns.EDNS{UDPSize: 1232, Version: 1}
	two[5] = 2 // questions
	queries := []struct {
		msg  []byte
		want string // type and code
		udp  bool   // only there, since the connection ends
	}{
		{ask("www.example", dns.TypeA).pack(t), "A NOERROR", false},
		{ask("www.example", dns.TypeAAAA).pack(t), "AAAA NOERROR", false},
		{ask("mail.example", dns.TypeMX).pack(t), "MX NOERROR", false},
		{ask("nothing.www.example", dns.TypeA).pack(t), "A NXDOMAIN", false},
		{ask("www.example.com", dns.TypeCAA).pack(t), "CAA REFUSED", false},
		{ask("www.example", dns.TypeAXFR).pack(t), "AXFR REFUSED", false},
		{ask("www.example", dns.TypeNAPTR).pack(t), "other NOERROR", false},
		{ask("www.example", 258).pack(t), "other NOERROR", false},
		{ask("nothing.www.example", 65535).pack(t), "other NXDOMAIN", false},
		{ask("nosoa.example", dns.TypeTXT).pack(t), "TXT SERVFAIL", false},
		{notify.pack(t), "SOA NOTIMP", false},
		{version.pack(t), "A BADVERS", false},
		{two, "none FORMERR", true},
	}
	l := startAt(t, Options{Address: "127.0.0.1:0"}, testTuning())
	var mu sync.Mutex
	want := map[string]uint64{}
	var wg sync.WaitGroup
	for i := range 24 {
		network := []string{"udp", "tcp"}[i%2]
		c := dial(t, l, network)
		wg.Go(func() {
			for range 20 {
				var sent []string
				for id, q := range queries {
					if q.udp && c.tcp() {
						continue
					}
					c.send(withID(q.msg, id))
					sent = append(sent, network+" "+q.want)
				}
				for range sent {
					if msg := c.receive(); int(msg[1]) >= len(queries) || msg[3]&0xf != c.rcode(queries[msg[1]].want) {
						t.Errorf("%x is not an answer to any query", msg)
					}
				}
				mu.Lock()
				for _, label := range sent {
					want[label]++
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	must(t, l.Shutdown(t.Context())) // an answer counts right after it is sent
	if got := counts(t, l.Stats()); !maps.Equal(got, want) {
		t.Errorf("counters %v\nwant %v", got, want)
	}
}

// rcode returns the lower bits of the code at the end of a label.
func (c client) rcode(label string) byte {
	for r := range dns.RCodeBadVers + 1 {
		if strings.HasSuffix(label, " "+r.String()) {
			return byte(r & 0xf)
		}
	}
	c.t.Errorf("no code in %s", label)
	return 0
}

// TestNotCounted has messages without an answer, answers that the limits hold back, and some that the
// system refuses. Only what was sent counts.
func TestNotCounted(t *testing.T) {
	r, _ := newResponder(testZones(t))
	query := ask("www.example", dns.TypeA).pack(t)
	response := withID(query, 1)
	response[2] |= 0x80
	socket := &packets{in: [][]byte{response, {1, 2, 3}}}
	for range 12 {
		socket.in = append(socket.in, query)
	}
	socket.in = append(socket.in, make([]byte, MaxUDPSize+1)) // FORMERR
	failures := 0
	socket.sending = func() error {
		if socket.sent == 3 && failures < 2 {
			failures++
			return syscall.EPERM
		}
		return nil
	}
	clock := &sharedClock{t: time.Now()}
	tun := testTuning()
	tun.now = clock.now
	tun.sleep = func(time.Duration, <-chan struct{}) bool { return false }
	l := &Listener{handler: r.Respond, log: &logs{}, tuning: tun, conns: newConnTable(tun), limiter: newLimiter(6, 0, nil, tun.now),
		closing: make(chan struct{})}
	l.readUDP(socket, l.newTally(UDP))
	// Of the 12 answers, 6 are whole, of which 2 are refused; of the others, 3 have TC and 3 are not sent.
	s := l.Stats()
	if got, want := counts(t, s), (map[string]uint64{"udp A NOERROR": 7, "udp none FORMERR": 1}); !maps.Equal(got, want) {
		t.Errorf("counters %v, want %v", got, want)
	}
	if s.AnswersTruncated != 3 || s.AnswersDropped != 3 || failures != 2 {
		t.Errorf("%d with TC, %d not sent and %d refused", s.AnswersTruncated, s.AnswersDropped, failures)
	}
}

// TestAnswerTimes has answers that take a time that is known, in a clock that only goes on with them.
func TestAnswerTimes(t *testing.T) {
	handling := []time.Duration{
		0, 10 * time.Microsecond, 10*time.Microsecond + 1, 30 * time.Microsecond, 2 * time.Millisecond, 5 * time.Millisecond,
		5*time.Millisecond + 1, time.Second, time.Hour,
	}
	var want Times
	for _, d := range handling {
		i, _ := slices.BinarySearch(TimeBounds(), d) // the first one that is not below d
		want.Counts[i]++
		want.Sum += d
	}
	if want.Counts[0] != 2 || want.Counts[8] != 1 || want.Counts[9] != 1 || want.Counts[len(want.Counts)-1] != 1 {
		t.Fatalf("the test has other bounds: %v", want.Counts)
	}
	query := ask("www.example", dns.TypeA).pack(t)

	// run answers one query for each of the times, less the one of sending over UDP.
	run := func(less time.Duration, serve func(l *Listener, clock *sharedClock)) Stats {
		clock := &sharedClock{t: time.Now()}
		tun := defaultTuning()
		tun.now = clock.now
		tun.sleep = func(time.Duration, <-chan struct{}) bool { return false }
		left := handling
		l := &Listener{tuning: tun, log: &logs{}, conns: newConnTable(tun), limiter: newLimiter(0, 0, nil, tun.now),
			closing: make(chan struct{}), jobs: make(chan job), handler: func(buf []byte, q Query) Reply {
				clock.add(left[0] - less)
				left = left[1:]
				return Reply{Message: buf[:copy(buf, q.Message)], Type: dns.TypeA}
			}}
		serve(l, clock)
		return l.Stats()
	}

	// Over UDP, the time to receive is not there, and the one to send is.
	const sending = 10 * time.Microsecond
	handling[0] += sending
	want.Sum += sending
	udp := run(sending, func(l *Listener, clock *sharedClock) {
		socket := &packets{received: func() { clock.add(3 * time.Second) }, sending: func() error { clock.add(sending); return nil }}
		for range handling {
			socket.in = append(socket.in, query)
		}
		l.readUDP(socket, l.newTally(UDP))
	})
	if got := udp.Times; got != [transports]Times{UDP: want} {
		t.Errorf("UDP: %v, want %v", got, want)
	}

	// Over TCP, neither the client that takes 9 seconds to send each message nor the 8 that it takes to
	// receive each answer are there. Each message is in another connection.
	tcp := run(0, func(l *Listener, clock *sharedClock) {
		answers := l.newTally(TCP)
		l.workers.Go(func() { l.work(answers, nil) })
		for range handling {
			serverSide(t, l, &slowClient{
				clock: clock, in: []arrival{{9 * time.Second, framed(len(query), query)}}, closes: true, takes: []time.Duration{8 * time.Second},
			}).serve()
		}
		close(l.jobs)
		l.workers.Wait()
	})
	if got := tcp.Times; got != [transports]Times{TCP: want} {
		t.Errorf("TCP: %v, want %v", got, want)
	}
}

// TestInventedTypes counts every type and every code that there may be. The ones that a client may
// make up have no counter of their own.
func TestInventedTypes(t *testing.T) {
	l := &Listener{conns: newConnTable(testTuning()), limiter: newLimiter(0, 0, nil, time.Now)}
	a := l.newTally(UDP)
	for typ := range 1 << 16 {
		a.add(dns.Type(typ), dns.RCodeNoError, 0)
	}
	for rcode := range dns.RCode(1 << 12) {
		a.add(dns.TypeA, rcode, 0)
	}
	got := counts(t, l.Stats())
	want := map[string]uint64{
		"udp none NOERROR": 1, "udp other NOERROR": 1<<16 - 24, "udp A NOERROR": 2, "udp A other": 1<<12 - 12,
	}
	for _, s := range strings.Fields("NS CNAME SOA PTR MX TXT AAAA SRV DS SSHFP RRSIG NSEC DNSKEY NSEC3 NSEC3PARAM TLSA SVCB HTTPS IXFR AXFR ANY CAA") {
		want["udp "+s+" NOERROR"] = 1
	}
	for _, s := range strings.Fields("FORMERR SERVFAIL NXDOMAIN NOTIMP REFUSED YXDOMAIN YXRRSET NXRRSET NOTAUTH NOTZONE BADVERS") {
		want["udp A "+s] = 1
	}
	if !maps.Equal(got, want) {
		t.Errorf("counters %v\nwant %v", got, want)
	}
	if n := testing.AllocsPerRun(100, func() { a.add(12345, 99, time.Minute) }); n > 0 {
		t.Errorf("%v allocations for each answer", n)
	}
}

func TestTimeBounds(t *testing.T) {
	b := TimeBounds()
	if !slices.IsSorted(b) || !slices.Contains(b, 5*time.Millisecond) { // the goal of specs/000
		t.Error(b)
	}
	b[0] = 0
	if TimeBounds()[0] == 0 {
		t.Error("the caller can change them")
	}
}

// BenchmarkReadUDP answers queries without the system in between: what a query costs to the server alone.
// Each goroutine has a socket, as with many queues.
func BenchmarkReadUDP(b *testing.B) {
	r, _ := newResponder(testZones(b))
	query := ask("www.example", dns.TypeA).pack(b)
	tun := defaultTuning()
	tun.sleep = func(time.Duration, <-chan struct{}) bool { return false }
	l := &Listener{handler: r.Respond, log: &logs{}, tuning: tun, conns: newConnTable(tun), limiter: newLimiter(1e8, 1e8, nil, tun.now),
		closing: make(chan struct{})} // limits that no benchmark reaches
	tallies := make(chan *tally, 1024)
	for range cap(tallies) {
		tallies <- l.newTally(UDP)
	}
	b.RunParallel(func(pb *testing.PB) {
		l.readUDP(&endless{query: query, more: pb.Next}, <-tallies)
	})
}

// BenchmarkListener has clients that ask over the loopback interface and wait for each answer.
func BenchmarkListener(b *testing.B) {
	for _, network := range []string{"udp", "tcp"} {
		b.Run(network, func(b *testing.B) {
			l := startAt(b, Options{Address: "127.0.0.1:0"}, testTuning())
			query := ask("www.example", dns.TypeA).pack(b)
			b.RunParallel(func(pb *testing.PB) {
				c := dial(b, l, network)
				msg, answer := query, make([]byte, MaxUDPSize)
				if c.tcp() {
					msg = framed(len(query), query)
				}
				for pb.Next() { // not with ask, whose buffer costs more than the answer
					_, err := c.Write(msg)
					must(b, err)
					_, err = c.Read(answer) // it comes whole, in one segment
					must(b, err)
				}
			})
		})
	}
}

// BenchmarkTally counts answers with a tally for each goroutine, as the server does, and with a single
// one for all of them.
func BenchmarkTally(b *testing.B) {
	for _, shared := range []bool{false, true} {
		b.Run(fmt.Sprintf("shared=%v", shared), func(b *testing.B) {
			one := &tally{}
			b.RunParallel(func(pb *testing.PB) {
				t := one
				if !shared {
					t = &tally{}
				}
				for pb.Next() {
					start := time.Now()
					t.add(dns.TypeA, dns.RCodeNoError, time.Since(start))
				}
			})
		})
	}
}

// endless is a UDP socket that always has the same query, while there is more to do.
type endless struct {
	query []byte
	more  func() bool
}

func (e *endless) ReadMsgUDPAddrPort(b, _ []byte) (n, oobn, flags int, addr netip.AddrPort, err error) {
	if !e.more() {
		return 0, 0, 0, netip.AddrPort{}, net.ErrClosed
	}
	return copy(b, e.query), 0, 0, netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 1}), 5300), nil
}

func (e *endless) WriteMsgUDPAddrPort(b, _ []byte, _ netip.AddrPort) (n, oobn int, err error) {
	return len(b), 0, nil
}
