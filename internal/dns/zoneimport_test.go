package dns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestImportZoneUniversalFormats(t *testing.T) {
	origin := mustName(t, "example.com.")

	t.Run("BIND RFC 1035 with directives, multiline, comments and conversions", func(t *testing.T) {
		zoneFile := `
$ORIGIN example.com.
$TTL 1h
@ IN SOA ns1.example.com. admin.example.com. (
    2026122301 ; serial
    3600       ; refresh
    600        ; retry
    86400      ; expire
    300 )      ; minimum
  IN NS ns1
  IN NS ns2
ns1 30m IN A 192.0.2.1
ns2 IN A 192.0.2.2
www IN A 192.0.2.10 ; disabled comment: staging node
@ IN SPF "v=spf1 -all"
@ IN ANAME target.other.net.
@ IN DNSKEY 257 3 13 AQID
`
		res, err := ImportZone(origin, []byte(zoneFile), FormatAuto)
		if err != nil {
			t.Fatalf("ImportZone(BIND): %v", err)
		}
		if res.Format != FormatBIND {
			t.Fatalf("Format = %s, want bind", res.Format)
		}
		if res.Skipped != 2 { // ANAME + DNSKEY
			t.Fatalf("Skipped = %d, want 2 (warnings: %+v)", res.Skipped, res.Warnings)
		}
		foundDisabled := false
		foundSPFAsTXT := false
		for _, item := range res.RRsets {
			if item.RRset.Name.Equal(mustName(t, "www.example.com.")) && item.Disabled && item.Comment == "staging node" {
				foundDisabled = true
			}
			if item.RRset.Name.Equal(origin) && item.RRset.Type == TypeTXT {
				foundSPFAsTXT = true
			}
		}
		if !foundDisabled || !foundSPFAsTXT {
			t.Fatalf("expected disabled metadata (%v) and SPF->TXT conversion (%v)", foundDisabled, foundSPFAsTXT)
		}

		// Round-trip export -> import.
		var sets []RRset
		for _, item := range res.RRsets {
			sets = append(sets, item.RRset)
		}
		z, _ := NewZone(origin, sets)
		exported := ExportBIND(z)
		res2, err := ImportZone(origin, exported, FormatBIND)
		if err != nil {
			t.Fatalf("re-import exported BIND: %v", err)
		}
		if len(res2.RRsets) != len(res.RRsets) {
			t.Fatalf("round-trip RRset count = %d, want %d", len(res2.RRsets), len(res.RRsets))
		}
	})

	t.Run("BIND $INCLUDE refused", func(t *testing.T) {
		if _, err := ImportZone(origin, []byte("$INCLUDE /etc/passwd\n"), FormatBIND); !errors.Is(err, ErrIncludeForbidden) {
			t.Fatalf("expected ErrIncludeForbidden, got %v", err)
		}
	})

	t.Run("AWS Route 53 JSON", func(t *testing.T) {
		raw := `{
			"ResourceRecordSets": [
				{"Name": "www.example.com.", "Type": "A", "TTL": 300, "ResourceRecords": [{"Value": "192.0.2.1"}]},
				{"Name": "app.example.com.", "Type": "A", "AliasTarget": {"DNSName": "elb.amazonaws.com."}},
				{"Name": "ha.example.com.", "Type": "A", "TTL": 60, "Failover": "PRIMARY", "HealthCheckId": "hc-1", "ResourceRecords": [{"Value": "192.0.2.2"}]}
			]
		}`
		res, err := ImportZone(origin, []byte(raw), FormatAuto)
		if err != nil || res.Format != FormatRoute53 || len(res.RRsets) != 2 || res.Skipped != 1 {
			t.Fatalf("Route53 import: err=%v fmt=%s rrsets=%d skipped=%d", err, res.Format, len(res.RRsets), res.Skipped)
		}
	})

	t.Run("Cloudflare JSON", func(t *testing.T) {
		raw := `{"result": [
			{"name": "www.example.com", "type": "A", "content": "192.0.2.5", "ttl": 1, "proxied": true, "comment": "web"},
			{"name": "example.com", "type": "MX", "content": "mail.example.com.", "priority": 10, "ttl": 600}
		]}`
		res, err := ImportZone(origin, []byte(raw), FormatAuto)
		if err != nil || res.Format != FormatCloudflare || len(res.RRsets) != 2 || len(res.Warnings) != 1 {
			t.Fatalf("Cloudflare import: err=%v fmt=%s rrsets=%d warnings=%d", err, res.Format, len(res.RRsets), len(res.Warnings))
		}
	})

	t.Run("Google Cloud DNS JSON", func(t *testing.T) {
		raw := `{"rrsets": [
			{"name": "api.example.com.", "type": "AAAA", "ttl": 300, "rrdatas": ["2001:db8::1"]}
		]}`
		res, err := ImportZone(origin, []byte(raw), FormatAuto)
		if err != nil || res.Format != FormatGCP || len(res.RRsets) != 1 {
			t.Fatalf("GCP import: err=%v fmt=%s rrsets=%d", err, res.Format, len(res.RRsets))
		}
	})

	t.Run("Azure DNS JSON", func(t *testing.T) {
		raw := `{"value": [
			{"name": "www", "type": "Microsoft.Network/dnszones/A", "properties": {"TTL": 300, "ARecords": [{"ipv4Address": "192.0.2.7"}]}},
			{"name": "@", "type": "Microsoft.Network/dnszones/TXT", "properties": {"TTL": 300, "TXTRecords": [{"value": ["v=spf1 -all"]}]}}
		]}`
		res, err := ImportZone(origin, []byte(raw), FormatAuto)
		if err != nil || res.Format != FormatAzure || len(res.RRsets) != 2 {
			t.Fatalf("Azure import: err=%v fmt=%s rrsets=%d", err, res.Format, len(res.RRsets))
		}
	})

	t.Run("Technitium JSON", func(t *testing.T) {
		raw := `{"response": {"records": [
			{"name": "www.example.com", "type": "A", "ttl": 300, "disabled": true, "comments": "maint", "rData": {"ipAddress": "192.0.2.9"}},
			{"name": "example.com", "type": "APP", "ttl": 300, "rData": {"appName": "SplitHorizon"}}
		]}}`
		res, err := ImportZone(origin, []byte(raw), FormatAuto)
		if err != nil || res.Format != FormatTechnitium || len(res.RRsets) != 1 || res.Skipped != 1 {
			t.Fatalf("Technitium import: err=%v fmt=%s rrsets=%d skipped=%d", err, res.Format, len(res.RRsets), res.Skipped)
		}
		if !res.RRsets[0].Disabled || res.RRsets[0].Comment != "maint" {
			t.Fatalf("Technitium metadata lost: %+v", res.RRsets[0])
		}
	})
}

func TestTLSAFromPEM(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "www.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	// Usage 3 (DANE-EE), Selector 1 (SPKI), Matching 1 (SHA-256).
	got, err := TLSAFromPEM(pemBytes, 3, 1, 1)
	if err != nil {
		t.Fatalf("TLSAFromPEM: %v", err)
	}
	if !strings.HasPrefix(got, "3 1 1 ") || len(got) != 6+64 {
		t.Fatalf("unexpected TLSA: %q", got)
	}
	// Selector 0 (Full cert), Matching 2 (SHA-512).
	got512, err := TLSAFromPEM(pemBytes, 3, 0, 2)
	if err != nil || !strings.HasPrefix(got512, "3 0 2 ") || len(got512) != 6+128 {
		t.Fatalf("unexpected TLSA SHA-512: %q err=%v", got512, err)
	}
	if _, err := TLSAFromPEM([]byte("not a pem"), 3, 1, 1); !errors.Is(err, ErrInvalidPEM) {
		t.Fatalf("expected ErrInvalidPEM, got %v", err)
	}
	if _, err := TLSAFromPEM(pemBytes, 4, 1, 1); !errors.Is(err, ErrInvalidTLSAArgs) {
		t.Fatalf("expected ErrInvalidTLSAArgs, got %v", err)
	}
}
