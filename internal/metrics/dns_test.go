package metrics

import (
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/server"
)

func TestDNSCollector(t *testing.T) {
	out := gather(t, DNSCollector(func() server.Stats {
		s := server.Stats{Connections: 3, ConnectionsRefused: 4, ConnectionsEvicted: 5, AnswersTruncated: 6, AnswersDropped: 7,
			Answers: []server.AnswerCount{{Transport: server.UDP, Type: "A", RCode: "NOERROR", Count: 9}, {Transport: server.TCP, Type: "other", RCode: "REFUSED", Count: 1}}}
		s.Times[server.UDP].Counts[0], s.Times[server.UDP].Counts[2] = 5, 3
		s.Times[server.UDP].Counts[len(server.TimeBounds())] = 1
		s.Times[server.UDP].Sum = 1500 * time.Millisecond
		s.Times[server.TCP].Counts[13], s.Times[server.TCP].Sum = 1, time.Second
		return s
	}))
	want := `# HELP udns_dns_answers_total DNS answers sent, by transport, type of the question and response code.
# TYPE udns_dns_answers_total counter
udns_dns_answers_total{transport="udp",type="A",rcode="NOERROR"} 9
udns_dns_answers_total{transport="tcp",type="other",rcode="REFUSED"} 1
# HELP udns_dns_answer_seconds Time from a whole query to its answer, by transport.
# TYPE udns_dns_answer_seconds histogram
udns_dns_answer_seconds_bucket{transport="udp",le="1e-05"} 5
udns_dns_answer_seconds_bucket{transport="udp",le="2.5e-05"} 5
udns_dns_answer_seconds_bucket{transport="udp",le="5e-05"} 8
udns_dns_answer_seconds_bucket{transport="udp",le="0.0001"} 8
udns_dns_answer_seconds_bucket{transport="udp",le="0.00025"} 8
udns_dns_answer_seconds_bucket{transport="udp",le="0.0005"} 8
udns_dns_answer_seconds_bucket{transport="udp",le="0.001"} 8
udns_dns_answer_seconds_bucket{transport="udp",le="0.0025"} 8
udns_dns_answer_seconds_bucket{transport="udp",le="0.005"} 8
udns_dns_answer_seconds_bucket{transport="udp",le="0.01"} 8
udns_dns_answer_seconds_bucket{transport="udp",le="0.025"} 8
udns_dns_answer_seconds_bucket{transport="udp",le="0.05"} 8
udns_dns_answer_seconds_bucket{transport="udp",le="0.1"} 8
udns_dns_answer_seconds_bucket{transport="udp",le="1"} 8
udns_dns_answer_seconds_bucket{transport="udp",le="+Inf"} 9
udns_dns_answer_seconds_sum{transport="udp"} 1.5
udns_dns_answer_seconds_count{transport="udp"} 9
udns_dns_answer_seconds_bucket{transport="tcp",le="1e-05"} 0
udns_dns_answer_seconds_bucket{transport="tcp",le="2.5e-05"} 0
udns_dns_answer_seconds_bucket{transport="tcp",le="5e-05"} 0
udns_dns_answer_seconds_bucket{transport="tcp",le="0.0001"} 0
udns_dns_answer_seconds_bucket{transport="tcp",le="0.00025"} 0
udns_dns_answer_seconds_bucket{transport="tcp",le="0.0005"} 0
udns_dns_answer_seconds_bucket{transport="tcp",le="0.001"} 0
udns_dns_answer_seconds_bucket{transport="tcp",le="0.0025"} 0
udns_dns_answer_seconds_bucket{transport="tcp",le="0.005"} 0
udns_dns_answer_seconds_bucket{transport="tcp",le="0.01"} 0
udns_dns_answer_seconds_bucket{transport="tcp",le="0.025"} 0
udns_dns_answer_seconds_bucket{transport="tcp",le="0.05"} 0
udns_dns_answer_seconds_bucket{transport="tcp",le="0.1"} 0
udns_dns_answer_seconds_bucket{transport="tcp",le="1"} 1
udns_dns_answer_seconds_bucket{transport="tcp",le="+Inf"} 1
udns_dns_answer_seconds_sum{transport="tcp"} 1
udns_dns_answer_seconds_count{transport="tcp"} 1
# HELP udns_dns_tcp_connections Open TCP connections to the DNS service.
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
