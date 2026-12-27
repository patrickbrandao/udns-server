package server

import (
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Stats has the counters of a Listener since it started, except for Connections. They are read one
// after the other while the server answers, so two of them may differ by the answers of that time.
type Stats struct {
	Connections        int    // TCP and DoT connections now, until the client has all that was sent
	ConnectionsRefused uint64 // over the limit of their source
	ConnectionsEvicted uint64 // closed to make room for another one, or for its memory
	AnswersTruncated   uint64 // sent with TC because of the limits of answers to a network
	AnswersDropped     uint64 // not sent because of those limits
	AnswersWithoutAA   uint64 // answers sent with AA=0 (delegations/referrals; F17, D-0064)
	ResponsesTruncated uint64 // answers sent with TC=1 (size truncation or RRL; F17, D-0064)
	SocketRXErrors     uint64 // socket receive errors (F17, D-0064)
	SocketTXErrors     uint64 // socket transmit errors (F17, D-0064)

	// Answers has the answers that the system took to send, also the ones of AnswersTruncated. It
	// has an item for each transport, type and code with at least one, always in the same order. The
	// number of items has a limit, whatever the clients ask for.
	Answers []AnswerCount
	// Times has how long those answers took, by Transport.
	Times [transports]Times
}

// AnswerCount is how many answers there were with the same transport, type and code.
type AnswerCount struct {
	Transport Transport
	// Type is the name of the type of the question; "other" for all the types without a counter of
	// their own, which are the ones that a client may make up; or "none" for an answer without a
	// question, since it could not be read.
	Type string
	// RCode is the name of the response code, or "other" for one that the server does not use.
	RCode string
	Count uint64
}

// Times is a distribution of times to answer. The time begins when the server has the whole message.
// Over UDP, it ends when the system has the answer. Over TCP, it ends when the answer is ready to be
// written to the connection, because the writing, and the answers before it, may wait for the client.
// So it has no time of the network, nor the time that a message waits in the system to be read.
type Times struct {
	// Counts has the answers up to each item of TimeBounds and above the previous one, and at the end
	// the ones above all. The sum of them is the number of answers.
	Counts [len(timeBounds) + 1]uint64
	Sum    time.Duration
}

// timeBounds goes from the time of a common answer, over the goal of 5 ms (specs/000), to what only a
// server that is stuck takes.
var timeBounds = [...]time.Duration{
	10 * time.Microsecond, 25 * time.Microsecond, 50 * time.Microsecond, 100 * time.Microsecond, 250 * time.Microsecond,
	500 * time.Microsecond, time.Millisecond, 2500 * time.Microsecond, 5 * time.Millisecond, 10 * time.Millisecond,
	25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, time.Second,
}

// TimeBounds returns the upper bounds of Times.Counts, each one included.
func TimeBounds() []time.Duration { return append([]time.Duration(nil), timeBounds[:]...) }

// countedTypes has the types with a counter of their own: the ones that a zone may have (D-0045), the
// ones of DNSSEC, and the ones that only a question has.
var countedTypes = [...]dns.Type{
	dns.TypeA, dns.TypeNS, dns.TypeCNAME, dns.TypeSOA, dns.TypePTR, dns.TypeMX, dns.TypeTXT, dns.TypeAAAA, dns.TypeSRV,
	dns.TypeDS, dns.TypeSSHFP, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY, dns.TypeNSEC3, dns.TypeNSEC3PARAM, dns.TypeTLSA,
	dns.TypeSVCB, dns.TypeHTTPS, dns.TypeIXFR, dns.TypeAXFR, dns.TypeANY, dns.TypeCAA,
}

// The slots of the types: these two, and then the ones of countedTypes.
const (
	otherType = iota
	noType
	firstType
	typeSlots = firstType + len(countedTypes)
)

// The slots of the codes: the ones up to NOTZONE are their own numbers.
const (
	badVers = int(dns.RCodeNotZone) + 1 + iota
	otherRCode
	rcodeSlots
)

// slotOfType has the slot of each type up to CAA, the highest of countedTypes.
var slotOfType = func() (slots [dns.TypeCAA + 1]uint8) {
	slots[0] = noType // it is reserved, and no one has a reason to ask for it (RFC 6895, section 3.1)
	for i, t := range countedTypes {
		slots[t] = uint8(firstType + i)
	}
	return slots
}()

func typeSlot(t dns.Type) int {
	if int(t) < len(slotOfType) {
		return int(slotOfType[t])
	}
	return otherType
}

func typeLabel(slot int) string {
	switch slot {
	case otherType:
		return "other"
	case noType:
		return "none"
	default:
		return countedTypes[slot-firstType].String()
	}
}

func rcodeSlot(r dns.RCode) int {
	switch {
	case r <= dns.RCodeNotZone:
		return int(r)
	case r == dns.RCodeBadVers:
		return badVers
	default:
		return otherRCode
	}
}

func rcodeLabel(slot int) string {
	switch slot {
	case badVers:
		return dns.RCodeBadVers.String()
	case otherRCode:
		return "other"
	default:
		return dns.RCode(slot).String() //nolint:gosec // up to NOTZONE
	}
}

// tally counts the answers of one goroutine that answers, and Stats adds all of them. With a single
// one for the server, each answer would wait for the memory that another processor has just changed.
type tally struct {
	transport Transport
	answers   [typeSlots][rcodeSlots]atomic.Uint64
	times     [len(timeBounds) + 1]atomic.Uint64
	sum       atomic.Int64
	withoutAA atomic.Uint64
	truncated atomic.Uint64
	rxErrors  atomic.Uint64
	txErrors  atomic.Uint64
	_         [64]byte // so that the next one in memory is not in the same line of the cache
}

// newTally returns a tally that Stats reads. It is only for before the goroutines start.
func (l *Listener) newTally(transport Transport) *tally {
	t := &tally{transport: transport}
	l.tallies = append(l.tallies, t)
	return t
}

// add counts an answer that was sent.
func (t *tally) add(typ dns.Type, rcode dns.RCode, took time.Duration) {
	t.answers[typeSlot(typ)][rcodeSlot(rcode)].Add(1)
	i := 0
	for i < len(timeBounds) && took > timeBounds[i] {
		i++
	}
	t.times[i].Add(1)
	t.sum.Add(int64(took))
}

// addFlags records the header flags byte (msg[2]) of a sent answer for AA=0 and TC=1 counters.
func (t *tally) addFlags(flags byte) {
	if flags&0x04 == 0 {
		t.withoutAA.Add(1)
	}
	if flags&0x02 != 0 {
		t.truncated.Add(1)
	}
}

func msgFlagsByte(msg []byte) byte {
	if len(msg) >= 3 {
		return msg[2]
	}
	return 0x04 // assume AA=1, TC=0 when empty
}

// Stats returns the counters.
func (l *Listener) Stats() Stats {
	s := l.conns.stats()
	if l.doqTable != nil {
		doqOpen, doqRefused, doqEvicted := l.doqTable.stats()
		s.Connections += doqOpen
		s.ConnectionsRefused += doqRefused
		s.ConnectionsEvicted += doqEvicted
	}
	s.AnswersTruncated, s.AnswersDropped = l.limiter.truncated.Load(), l.limiter.dropped.Load()
	if l.dotLimiter != nil {
		s.AnswersDropped += l.dotLimiter.dropped.Load()
	}
	if l.doqLimiter != nil {
		s.AnswersDropped += l.doqLimiter.dropped.Load()
	}
	if l.tcpUpdateLimiter != nil {
		s.AnswersDropped += l.tcpUpdateLimiter.dropped.Load()
	}
	collectTallies(l.tallies, &s)
	return s
}

func collectTallies(tallies []*tally, s *Stats) {
	var answers [transports][typeSlots][rcodeSlots]uint64
	for _, t := range tallies {
		if t == nil {
			continue
		}
		for typ := range t.answers {
			for rcode := range t.answers[typ] {
				answers[t.transport][typ][rcode] += t.answers[typ][rcode].Load()
			}
		}
		times := &s.Times[t.transport]
		for i := range t.times {
			times.Counts[i] += t.times[i].Load()
		}
		times.Sum += time.Duration(t.sum.Load())
		s.AnswersWithoutAA += t.withoutAA.Load()
		s.ResponsesTruncated += t.truncated.Load()
		s.SocketRXErrors += t.rxErrors.Load()
		s.SocketTXErrors += t.txErrors.Load()
	}
	for transport := range answers {
		for typ := range answers[transport] {
			for rcode, n := range answers[transport][typ] {
				if n > 0 {
					s.Answers = append(s.Answers, AnswerCount{
						Transport: Transport(transport), Type: typeLabel(typ), RCode: rcodeLabel(rcode), Count: n,
					})
				}
			}
		}
	}
}

// MergeStats combines several Stats snapshots into one, summing connection counts, rate-limit
// counters, answer counts, and latency histograms across transports.
func MergeStats(parts ...Stats) Stats {
	var out Stats
	type answerKey struct {
		transport Transport
		typ       string
		rcode     string
	}
	var merged map[answerKey]uint64
	var order []answerKey
	for _, p := range parts {
		out.Connections += p.Connections
		out.ConnectionsRefused += p.ConnectionsRefused
		out.ConnectionsEvicted += p.ConnectionsEvicted
		out.AnswersTruncated += p.AnswersTruncated
		out.AnswersDropped += p.AnswersDropped
		out.AnswersWithoutAA += p.AnswersWithoutAA
		out.ResponsesTruncated += p.ResponsesTruncated
		out.SocketRXErrors += p.SocketRXErrors
		out.SocketTXErrors += p.SocketTXErrors
		for tr := range out.Times {
			for i := range out.Times[tr].Counts {
				out.Times[tr].Counts[i] += p.Times[tr].Counts[i]
			}
			out.Times[tr].Sum += p.Times[tr].Sum
		}
		for _, a := range p.Answers {
			if merged == nil {
				merged = make(map[answerKey]uint64, len(p.Answers))
			}
			k := answerKey{transport: a.Transport, typ: a.Type, rcode: a.RCode}
			if _, exists := merged[k]; !exists {
				order = append(order, k)
			}
			merged[k] += a.Count
		}
	}
	for _, k := range order {
		if n := merged[k]; n > 0 {
			out.Answers = append(out.Answers, AnswerCount{
				Transport: k.transport, Type: k.typ, RCode: k.rcode, Count: n,
			})
		}
	}
	return out
}
