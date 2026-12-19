package metrics

import (
	"maps"
	"slices"
	"strconv"
	"time"
)

// APIStats has the counters of the HTTP API since the server started, except for Connections.
type APIStats struct {
	Answers map[int]uint64 // by status
	// Listeners has the ones of each service in use: http and https.
	Listeners []APIListener
	// CertificateExpires is the end of the server TLS certificate (HTTPS and DoT); zero without it.
	CertificateExpires time.Time
}

// APIListener has the connections of a service.
type APIListener struct {
	Service          string
	Connections      int
	Refused, Evicted uint64
}

// APICollector writes the counters of the HTTP API (specs/014). stats is called on each scrape.
func APICollector(stats func() APIStats) Collector {
	return CollectorFunc(func(w *Writer) {
		s := stats()
		w.Family("udns_http_answers_total", "Answers of the HTTP API, by status.", Counter)
		for _, status := range slices.Sorted(maps.Keys(s.Answers)) {
			w.Sample(float64(s.Answers[status]), L("status", strconv.Itoa(status)))
		}
		w.Family("udns_http_connections", "Open connections to the HTTP and HTTPS services.", Gauge)
		for _, l := range s.Listeners {
			w.Sample(float64(l.Connections), L("service", l.Service))
		}
		w.Family("udns_http_connections_refused_total",
			"Connections to the HTTP and HTTPS services closed at once, because there were too many.", Counter)
		for _, l := range s.Listeners {
			w.Sample(float64(l.Refused), L("service", l.Service))
		}
		w.Family("udns_http_connections_evicted_total",
			"Connections to the HTTP and HTTPS services without a request in progress closed to make room for another one.", Counter)
		for _, l := range s.Listeners {
			w.Sample(float64(l.Evicted), L("service", l.Service))
		}
		if !s.CertificateExpires.IsZero() {
			w.Family("udns_https_certificate_expiry_timestamp_seconds",
				"End of the validity of the server TLS certificate, in seconds since the Unix epoch.", Gauge)
			w.Sample(float64(s.CertificateExpires.Unix()))
		}
	})
}
