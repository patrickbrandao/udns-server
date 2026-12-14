package metrics

import "github.com/patrickbrandao/udns-server/internal/server"

// DNSCollector writes the counters of the DNS service (specs/014): its TCP connections, and
// the answers over UDP held back by the limits for each network. stats is called on each
// scrape.
func DNSCollector(stats func() server.Stats) Collector {
	return CollectorFunc(func(w *Writer) {
		s := stats()
		w.Family("udns_dns_tcp_connections", "Open TCP connections to the DNS service.", Gauge)
		w.Sample(float64(s.Connections))
		w.Family("udns_dns_tcp_connections_refused_total",
			"TCP connections to the DNS service closed at once, because their source had too many.", Counter)
		w.Sample(float64(s.ConnectionsRefused))
		w.Family("udns_dns_tcp_connections_evicted_total",
			"TCP connections to the DNS service closed to make room for another one, or for its memory.", Counter)
		w.Sample(float64(s.ConnectionsEvicted))
		w.Family("udns_dns_limited_answers_total",
			"DNS answers over UDP above the limits for a network, by what was done: sent without records and with TC "+
				"(truncated), or not sent (dropped).", Counter)
		w.Sample(float64(s.AnswersTruncated), L("action", "truncated"))
		w.Sample(float64(s.AnswersDropped), L("action", "dropped"))
	})
}
