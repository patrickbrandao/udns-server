package metrics

import "github.com/patrickbrandao/udns-server/internal/server"

// DNSCollectorOptions configures optional F17 behavior of DNSCollectorWithOptions
// (specs/014, specs/016, D-0064).
type DNSCollectorOptions struct {
	// InhibitZero omits zero-valued series (such as unused transports in udns_dns_answer_seconds
	// and zero-valued counters) to reduce Prometheus cardinality.
	InhibitZero bool
	// ZoneMemoryBytes optionally returns the consolidated estimated memory in bytes of all
	// served zones (unsigned records plus DNSSEC signatures/denial chains).
	ZoneMemoryBytes func() uint64
}

// DNSCollector writes the counters of the DNS service (specs/014, specs/018): its answers and
// their times across UDP, TCP, DoT, DoH and DoQ, its TCP/DoT connections, the answers held back
// by the limits for each network, and F17 operational counters. stats is called on each scrape.
func DNSCollector(stats func() server.Stats) Collector {
	return DNSCollectorWithOptions(stats, DNSCollectorOptions{})
}

// DNSCollectorWithOptions is like DNSCollector with optional F17 cardinality inhibition and
// consolidated zone memory reporting (specs/014, specs/016, D-0064).
func DNSCollectorWithOptions(stats func() server.Stats, opts DNSCollectorOptions) Collector {
	return CollectorFunc(func(w *Writer) {
		s := stats()
		w.Family("udns_dns_answers_total", "DNS answers sent, by transport, type of the question and response code.", Counter)
		for _, a := range s.Answers {
			if opts.InhibitZero && a.Count == 0 {
				continue
			}
			w.Sample(float64(a.Count), L("transport", a.Transport.String()), L("type", a.Type), L("rcode", a.RCode))
		}
		w.Family("udns_dns_answer_seconds", "Time from a whole query to its answer, by transport.", Histogram)
		var bounds []float64
		for _, bound := range server.TimeBounds() {
			bounds = append(bounds, bound.Seconds())
		}
		for _, transport := range []server.Transport{server.UDP, server.TCP, server.DoT, server.DoH, server.DoHH3, server.DoQ} {
			t := s.Times[transport]
			if opts.InhibitZero && transportTotal(t.Counts[:]) == 0 {
				continue
			}
			w.Distribution(bounds, t.Counts[:], t.Sum.Seconds(), L("transport", transport.String()))
		}
		w.Family("udns_dns_tcp_connections", "Open TCP and DoT connections to the DNS service.", Gauge)
		w.Sample(float64(s.Connections))
		w.Family("udns_dns_tcp_connections_refused_total",
			"TCP and DoT connections to the DNS service closed at once, because their source had too many.", Counter)
		w.Sample(float64(s.ConnectionsRefused))
		w.Family("udns_dns_tcp_connections_evicted_total",
			"TCP and DoT connections to the DNS service closed to make room for another one, or for its memory.", Counter)
		w.Sample(float64(s.ConnectionsEvicted))
		w.Family("udns_dns_limited_answers_total",
			"DNS answers above the limits for a network, by what was done: sent without records and with TC "+
				"(truncated, UDP), or not sent (dropped, UDP, TCP UPDATE, DoT and DoH).", Counter)
		if !opts.InhibitZero || s.AnswersTruncated > 0 {
			w.Sample(float64(s.AnswersTruncated), L("action", "truncated"))
		}
		if !opts.InhibitZero || s.AnswersDropped > 0 {
			w.Sample(float64(s.AnswersDropped), L("action", "dropped"))
		}
		if !opts.InhibitZero || s.AnswersWithoutAA > 0 {
			w.Family("udns_answers_without_aa_total", "DNS answers sent without the Authoritative Answer (AA) bit, such as delegations.", Counter)
			w.Sample(float64(s.AnswersWithoutAA))
		}
		if !opts.InhibitZero || s.ResponsesTruncated > 0 {
			w.Family("udns_responses_truncated_total", "DNS responses sent with the Truncated (TC) bit set.", Counter)
			w.Sample(float64(s.ResponsesTruncated))
		}
		if !opts.InhibitZero || s.SocketRXErrors > 0 {
			w.Family("udns_socket_rx_errors_total", "Errors receiving DNS packets on network sockets.", Counter)
			w.Sample(float64(s.SocketRXErrors))
		}
		if !opts.InhibitZero || s.SocketTXErrors > 0 {
			w.Family("udns_socket_tx_errors_total", "Errors transmitting DNS responses on network sockets.", Counter)
			w.Sample(float64(s.SocketTXErrors))
		}
		if opts.ZoneMemoryBytes != nil {
			w.Family("udns_zone_memory_bytes", "Estimated memory in bytes used by served zones, including DNSSEC signatures and denial chains.", Gauge)
			w.Sample(float64(opts.ZoneMemoryBytes()))
		}
	})
}

func transportTotal(counts []uint64) uint64 {
	var total uint64
	for _, c := range counts {
		total += c
	}
	return total
}
