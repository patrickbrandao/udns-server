package metrics

import (
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/cert"
)

func TestCertCollector(t *testing.T) {
	notAfter := time.Unix(1800000000, 0).UTC()

	// Healthy certificate.
	out := gather(t, CertCollector(func() cert.Status {
		return cert.Status{
			NotAfter:       notAfter,
			Source:         cert.SourceACME,
			RenewalFailing: false,
		}
	}))
	wants := []string{
		"udns_tls_cert_not_after_timestamp_seconds 1.8e+09",
		"udns_tls_cert_renewal_failing 0",
	}
	for _, want := range wants {
		if !strings.Contains(out, "\n"+want+"\n") {
			t.Errorf("missing line %q in:\n%s", want, out)
		}
	}

	// Failing renewal while keeping current certificate.
	outFailing := gather(t, CertCollector(func() cert.Status {
		return cert.Status{
			NotAfter:       notAfter,
			Source:         cert.SourceACME,
			RenewalFailing: true,
			LastError:      "ca unavailable",
		}
	}))
	for _, want := range []string{
		"udns_tls_cert_not_after_timestamp_seconds 1.8e+09",
		"udns_tls_cert_renewal_failing 1",
	} {
		if !strings.Contains(outFailing, "\n"+want+"\n") {
			t.Errorf("missing line %q in:\n%s", want, outFailing)
		}
	}

	// No active certificate yet, initial issuance failing.
	outNoCert := gather(t, CertCollector(func() cert.Status {
		return cert.Status{
			Source:         cert.SourceACME,
			RenewalFailing: true,
		}
	}))
	if strings.Contains(outNoCert, "udns_tls_cert_not_after_timestamp_seconds") {
		t.Errorf("not_after must be absent when no certificate is loaded:\n%s", outNoCert)
	}
	if !strings.Contains(outNoCert, "\nudns_tls_cert_renewal_failing 1\n") {
		t.Errorf("missing renewal_failing=1:\n%s", outNoCert)
	}
}
