package cert

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"
	"time"
)

func TestWave2AE3b8ACMEClientClonesDefaultTransport(t *testing.T) {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok || base == nil {
		t.Fatalf("expected *http.Transport for http.DefaultTransport, got %T", http.DefaultTransport)
	}
	origTLS := base.TLSClientConfig

	c := newACMEClient("https://acme.example.test/directory", nil, time.Millisecond)
	tr, ok := c.httpClient.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("acmeClient transport = %T, want *http.Transport", c.httpClient.Transport)
	}
	if tr == base {
		t.Fatal("acmeClient transport must be a clone, not http.DefaultTransport itself")
	}
	if tr.Proxy == nil {
		t.Fatal("cloned transport lost Proxy (http.ProxyFromEnvironment)")
	}
	if !tr.ForceAttemptHTTP2 {
		t.Fatal("cloned transport lost ForceAttemptHTTP2")
	}
	if tr.TLSHandshakeTimeout == 0 || tr.IdleConnTimeout == 0 {
		t.Fatalf("cloned transport lost timeouts: tls=%v idle=%v", tr.TLSHandshakeTimeout, tr.IdleConnTimeout)
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("cloned transport MinVersion = %+v, want TLS 1.2", tr.TLSClientConfig)
	}
	if base.TLSClientConfig != nil && (base.TLSClientConfig == tr.TLSClientConfig || base.TLSClientConfig.MinVersion != 0) {
		t.Fatalf("newACMEClient mutated http.DefaultTransport.TLSClientConfig: %+v (orig=%+v)", base.TLSClientConfig, origTLS)
	}

	// Custom httpClient preserves RootCAs and higher MinVersion without mutating caller's transport.
	pool := x509.NewCertPool()
	customTr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS13,
		},
	}
	customClient := &http.Client{Transport: customTr}
	cCustom := newACMEClient("https://acme.example.test/directory", customClient, time.Millisecond)
	gotCustomTr, ok := cCustom.httpClient.Transport.(*http.Transport)
	if !ok || gotCustomTr == customTr {
		t.Fatalf("custom transport not cloned: %T", cCustom.httpClient.Transport)
	}
	if gotCustomTr.TLSClientConfig == nil || gotCustomTr.TLSClientConfig.RootCAs != pool || gotCustomTr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("custom TLSClientConfig not preserved: %+v", gotCustomTr.TLSClientConfig)
	}

	// Custom httpClient with lower MinVersion gets raised to TLS 1.2 without mutating caller.
	lowTr := &http.Transport{
		TLSClientConfig: &tls.Config{ //nolint:gosec // G402: intentionally testing upgrade from TLS 1.0 to TLS 1.2
			RootCAs:    pool,
			MinVersion: tls.VersionTLS10,
		},
	}
	cLow := newACMEClient("https://acme.example.test/directory", &http.Client{Transport: lowTr}, time.Millisecond)
	gotLowTr, ok := cLow.httpClient.Transport.(*http.Transport)
	if !ok || gotLowTr == nil {
		t.Fatalf("low MinVersion transport = %T, want *http.Transport", cLow.httpClient.Transport)
	}
	if gotLowTr.TLSClientConfig.MinVersion != tls.VersionTLS12 || gotLowTr.TLSClientConfig.RootCAs != pool {
		t.Fatalf("low MinVersion transport = %+v, want TLS 1.2 with preserved RootCAs", gotLowTr.TLSClientConfig)
	}
	if lowTr.TLSClientConfig.MinVersion != tls.VersionTLS10 {
		t.Fatal("newACMEClient mutated caller's TLSClientConfig.MinVersion")
	}

	// Custom httpClient with nil Transport gets cloned default transport.
	cNilTr := newACMEClient("https://acme.example.test/directory", &http.Client{Timeout: 5 * time.Second}, time.Millisecond)
	gotNilTr, ok := cNilTr.httpClient.Transport.(*http.Transport)
	if !ok || gotNilTr == nil || gotNilTr.Proxy == nil || gotNilTr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("nil Transport fallback = %+v", gotNilTr)
	}
}
