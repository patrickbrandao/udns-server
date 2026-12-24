package metrics

import (
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/server"
)

func TestDNSCollector(t *testing.T) {
	out := gather(t, DNSCollector(func() server.Stats {
		s := server.Stats{
			Connections:        3,
			ConnectionsRefused: 4,
			ConnectionsEvicted: 5,
			AnswersTruncated:   6,
			AnswersDropped:     7,
			Answers: []server.AnswerCount{
				{Transport: server.UDP, Type: "A", RCode: "NOERROR", Count: 9},
				{Transport: server.TCP, Type: "other", RCode: "REFUSED", Count: 1},
				{Transport: server.DoT, Type: "AAAA", RCode: "NOERROR", Count: 2},
				{Transport: server.DoH, Type: "TXT", RCode: "NXDOMAIN", Count: 4},
				{Transport: server.DoHH3, Type: "A", RCode: "NOERROR", Count: 1},
				{Transport: server.DoQ, Type: "AAAA", RCode: "NOERROR", Count: 3},
			},
		}
		s.Times[server.UDP].Counts[0], s.Times[server.UDP].Counts[2] = 5, 3
		s.Times[server.UDP].Counts[len(server.TimeBounds())] = 1
		s.Times[server.UDP].Sum = 1500 * time.Millisecond
		s.Times[server.TCP].Counts[13], s.Times[server.TCP].Sum = 1, time.Second
		s.Times[server.DoT].Counts[1], s.Times[server.DoT].Sum = 2, 40*time.Microsecond
		s.Times[server.DoH].Counts[6], s.Times[server.DoH].Sum = 4, 3*time.Millisecond
		s.Times[server.DoHH3].Counts[5], s.Times[server.DoHH3].Sum = 1, 500*time.Microsecond
		s.Times[server.DoQ].Counts[3], s.Times[server.DoQ].Sum = 3, 250*time.Microsecond
		return s
	}))
	want := `# HELP udns_dns_answers_total DNS answers sent, by transport, type of the question and response code.
# TYPE udns_dns_answers_total counter
udns_dns_answers_total{transport="udp",type="A",rcode="NOERROR"} 9
udns_dns_answers_total{transport="tcp",type="other",rcode="REFUSED"} 1
udns_dns_answers_total{transport="dot",type="AAAA",rcode="NOERROR"} 2
udns_dns_answers_total{transport="doh",type="TXT",rcode="NXDOMAIN"} 4
udns_dns_answers_total{transport="doh-h3",type="A",rcode="NOERROR"} 1
udns_dns_answers_total{transport="doq",type="AAAA",rcode="NOERROR"} 3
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
udns_dns_answer_seconds_bucket{transport="dot",le="1e-05"} 0
udns_dns_answer_seconds_bucket{transport="dot",le="2.5e-05"} 2
udns_dns_answer_seconds_bucket{transport="dot",le="5e-05"} 2
udns_dns_answer_seconds_bucket{transport="dot",le="0.0001"} 2
udns_dns_answer_seconds_bucket{transport="dot",le="0.00025"} 2
udns_dns_answer_seconds_bucket{transport="dot",le="0.0005"} 2
udns_dns_answer_seconds_bucket{transport="dot",le="0.001"} 2
udns_dns_answer_seconds_bucket{transport="dot",le="0.0025"} 2
udns_dns_answer_seconds_bucket{transport="dot",le="0.005"} 2
udns_dns_answer_seconds_bucket{transport="dot",le="0.01"} 2
udns_dns_answer_seconds_bucket{transport="dot",le="0.025"} 2
udns_dns_answer_seconds_bucket{transport="dot",le="0.05"} 2
udns_dns_answer_seconds_bucket{transport="dot",le="0.1"} 2
udns_dns_answer_seconds_bucket{transport="dot",le="1"} 2
udns_dns_answer_seconds_bucket{transport="dot",le="+Inf"} 2
udns_dns_answer_seconds_sum{transport="dot"} 4e-05
udns_dns_answer_seconds_count{transport="dot"} 2
udns_dns_answer_seconds_bucket{transport="doh",le="1e-05"} 0
udns_dns_answer_seconds_bucket{transport="doh",le="2.5e-05"} 0
udns_dns_answer_seconds_bucket{transport="doh",le="5e-05"} 0
udns_dns_answer_seconds_bucket{transport="doh",le="0.0001"} 0
udns_dns_answer_seconds_bucket{transport="doh",le="0.00025"} 0
udns_dns_answer_seconds_bucket{transport="doh",le="0.0005"} 0
udns_dns_answer_seconds_bucket{transport="doh",le="0.001"} 4
udns_dns_answer_seconds_bucket{transport="doh",le="0.0025"} 4
udns_dns_answer_seconds_bucket{transport="doh",le="0.005"} 4
udns_dns_answer_seconds_bucket{transport="doh",le="0.01"} 4
udns_dns_answer_seconds_bucket{transport="doh",le="0.025"} 4
udns_dns_answer_seconds_bucket{transport="doh",le="0.05"} 4
udns_dns_answer_seconds_bucket{transport="doh",le="0.1"} 4
udns_dns_answer_seconds_bucket{transport="doh",le="1"} 4
udns_dns_answer_seconds_bucket{transport="doh",le="+Inf"} 4
udns_dns_answer_seconds_sum{transport="doh"} 0.003
udns_dns_answer_seconds_count{transport="doh"} 4
udns_dns_answer_seconds_bucket{transport="doh-h3",le="1e-05"} 0
udns_dns_answer_seconds_bucket{transport="doh-h3",le="2.5e-05"} 0
udns_dns_answer_seconds_bucket{transport="doh-h3",le="5e-05"} 0
udns_dns_answer_seconds_bucket{transport="doh-h3",le="0.0001"} 0
udns_dns_answer_seconds_bucket{transport="doh-h3",le="0.00025"} 0
udns_dns_answer_seconds_bucket{transport="doh-h3",le="0.0005"} 1
udns_dns_answer_seconds_bucket{transport="doh-h3",le="0.001"} 1
udns_dns_answer_seconds_bucket{transport="doh-h3",le="0.0025"} 1
udns_dns_answer_seconds_bucket{transport="doh-h3",le="0.005"} 1
udns_dns_answer_seconds_bucket{transport="doh-h3",le="0.01"} 1
udns_dns_answer_seconds_bucket{transport="doh-h3",le="0.025"} 1
udns_dns_answer_seconds_bucket{transport="doh-h3",le="0.05"} 1
udns_dns_answer_seconds_bucket{transport="doh-h3",le="0.1"} 1
udns_dns_answer_seconds_bucket{transport="doh-h3",le="1"} 1
udns_dns_answer_seconds_bucket{transport="doh-h3",le="+Inf"} 1
udns_dns_answer_seconds_sum{transport="doh-h3"} 0.0005
udns_dns_answer_seconds_count{transport="doh-h3"} 1
udns_dns_answer_seconds_bucket{transport="doq",le="1e-05"} 0
udns_dns_answer_seconds_bucket{transport="doq",le="2.5e-05"} 0
udns_dns_answer_seconds_bucket{transport="doq",le="5e-05"} 0
udns_dns_answer_seconds_bucket{transport="doq",le="0.0001"} 3
udns_dns_answer_seconds_bucket{transport="doq",le="0.00025"} 3
udns_dns_answer_seconds_bucket{transport="doq",le="0.0005"} 3
udns_dns_answer_seconds_bucket{transport="doq",le="0.001"} 3
udns_dns_answer_seconds_bucket{transport="doq",le="0.0025"} 3
udns_dns_answer_seconds_bucket{transport="doq",le="0.005"} 3
udns_dns_answer_seconds_bucket{transport="doq",le="0.01"} 3
udns_dns_answer_seconds_bucket{transport="doq",le="0.025"} 3
udns_dns_answer_seconds_bucket{transport="doq",le="0.05"} 3
udns_dns_answer_seconds_bucket{transport="doq",le="0.1"} 3
udns_dns_answer_seconds_bucket{transport="doq",le="1"} 3
udns_dns_answer_seconds_bucket{transport="doq",le="+Inf"} 3
udns_dns_answer_seconds_sum{transport="doq"} 0.00025
udns_dns_answer_seconds_count{transport="doq"} 3
# HELP udns_dns_tcp_connections Open TCP and DoT connections to the DNS service.
# TYPE udns_dns_tcp_connections gauge
udns_dns_tcp_connections 3
# HELP udns_dns_tcp_connections_refused_total TCP and DoT connections to the DNS service closed at once, because their source had too many.
# TYPE udns_dns_tcp_connections_refused_total counter
udns_dns_tcp_connections_refused_total 4
# HELP udns_dns_tcp_connections_evicted_total TCP and DoT connections to the DNS service closed to make room for another one, or for its memory.
# TYPE udns_dns_tcp_connections_evicted_total counter
udns_dns_tcp_connections_evicted_total 5
# HELP udns_dns_limited_answers_total DNS answers above the limits for a network, by what was done: sent without records and with TC (truncated, UDP), or not sent (dropped, UDP, TCP UPDATE, DoT and DoH).
# TYPE udns_dns_limited_answers_total counter
udns_dns_limited_answers_total{action="truncated"} 6
udns_dns_limited_answers_total{action="dropped"} 7
`
	if out != want {
		t.Errorf("output:\n%s\nwant:\n%s", out, want)
	}
}
