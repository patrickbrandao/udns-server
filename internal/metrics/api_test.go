package metrics

import (
	"strings"
	"testing"
	"time"
)

func TestAPICollector(t *testing.T) {
	out := gather(t, APICollector(func() APIStats {
		return APIStats{Answers: map[int]uint64{503: 1, 200: 7}, Listeners: []APIListener{{"http", 1, 2, 3}, {"https", 4, 5, 6}},
			CertificateExpires: time.Unix(1800000000, 0)}
	}))
	var samples []string
	for line := range strings.Lines(out) {
		if !strings.HasPrefix(line, "#") {
			samples = append(samples, line)
		}
	}
	want := `udns_http_answers_total{status="200"} 7
udns_http_answers_total{status="503"} 1
udns_http_connections{service="http"} 1
udns_http_connections{service="https"} 4
udns_http_connections_refused_total{service="http"} 2
udns_http_connections_refused_total{service="https"} 5
udns_http_connections_evicted_total{service="http"} 3
udns_http_connections_evicted_total{service="https"} 6
udns_https_certificate_expiry_timestamp_seconds 1.8e+09
`
	if got := strings.Join(samples, ""); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if out := gather(t, APICollector(func() APIStats { return APIStats{} })); strings.Contains(out, "certificate") {
		t.Errorf("without HTTPS:\n%s", out)
	}
}
