package metrics

import (
	"testing"

	"github.com/patrickbrandao/udns-server/internal/server"
)

func TestDNSCollector(t *testing.T) {
	out := gather(t, DNSCollector(func() server.Stats {
		return server.Stats{Connections: 3, ConnectionsRefused: 4, ConnectionsEvicted: 5, AnswersTruncated: 6, AnswersDropped: 7}
	}))
	want := `# HELP udns_dns_tcp_connections Open TCP connections to the DNS service.
# TYPE udns_dns_tcp_connections gauge
udns_dns_tcp_connections 3
# HELP udns_dns_tcp_connections_refused_total TCP connections to the DNS service closed at once, because their source had too many.
# TYPE udns_dns_tcp_connections_refused_total counter
udns_dns_tcp_connections_refused_total 4
# HELP udns_dns_tcp_connections_evicted_total TCP connections to the DNS service closed to make room for another one, or for its memory.
# TYPE udns_dns_tcp_connections_evicted_total counter
udns_dns_tcp_connections_evicted_total 5
# HELP udns_dns_limited_answers_total DNS answers over UDP above the limits for a network, by what was done: sent without records and with TC (truncated), or not sent (dropped).
# TYPE udns_dns_limited_answers_total counter
udns_dns_limited_answers_total{action="truncated"} 6
udns_dns_limited_answers_total{action="dropped"} 7
`
	if out != want {
		t.Errorf("output:\n%s\nwant:\n%s", out, want)
	}
}
