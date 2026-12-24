package metrics

import "github.com/patrickbrandao/udns-server/internal/server"

// DNSCollector writes the counters of the DNS service (specs/014, specs/018): its answers and
// their times across UDP, TCP, DoT and DoH, its TCP/DoT connections, and the answers held back by
// the limits for each network. stats is called on each scrape.
func DNSCollector(stats func() server.Stats) Collector {
	return CollectorFunc(func(w *Writer) {
		s := stats()
		w.Family("udns_dns_answers_total", "DNS answers sent, by transport, type of the question and response code.", Counter)
		for _, a := range s.Answers {
			w.Sample(float64(a.Count), L("transport", a.Transport.String()), L("type", a.Type), L("rcode", a.RCode))
		}
		w.Family("udns_dns_answer_seconds", "Time from a whole query to its answer, by transport.", Histogram)
		var bounds []float64
		for _, bound := range server.TimeBounds() {
			bounds = append(bounds, bound.Seconds())
		}
		for _, transport := range []server.Transport{server.UDP, server.TCP, server.DoT, server.DoH, server.DoHH3, server.DoQ} {
			t := s.Times[transport]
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
		w.Sample(float64(s.AnswersTruncated), L("action", "truncated"))
		w.Sample(float64(s.AnswersDropped), L("action", "dropped"))
	})
}
