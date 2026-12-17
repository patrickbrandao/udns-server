package metrics

import "github.com/patrickbrandao/udns-server/internal/cert"

// CertCollector writes the expiration time and renewal health of the server's HTTPS
// TLS certificate (specs/003, specs/014). status is called on each scrape.
func CertCollector(status func() cert.Status) Collector {
	return CollectorFunc(func(w *Writer) {
		s := status()
		if !s.NotAfter.IsZero() {
			w.Family("udns_tls_cert_not_after_timestamp_seconds",
				"Expiration time of the active HTTPS TLS certificate, in seconds since the Unix epoch.", Gauge)
			w.Sample(float64(s.NotAfter.Unix()))
		}
		w.Family("udns_tls_cert_renewal_failing",
			"Whether renewal or reload of the HTTPS TLS certificate is currently failing (1) or healthy (0).", Gauge)
		w.Sample(boolValue(s.RenewalFailing))
	})
}
