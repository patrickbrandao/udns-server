package dns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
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

func TestAudit019ZoneImportTechnitiumOriginAndJSONQuoting(t *testing.T) {
	origin := mustName(t, "example.com.")

	findSet := func(t *testing.T, res *ImportResult, ownerStr string, typ Type) RRset {
		t.Helper()
		want := mustName(t, ownerStr)
		for _, item := range res.RRsets {
			if item.RRset.Name.Equal(want) && item.RRset.Type == typ {
				return item.RRset
			}
		}
		t.Fatalf("missing RRset %s %s in %+v", ownerStr, typ, res.RRsets)
		return RRset{}
	}

	firstText := func(s RRset) string {
		for r := range s.Records() {
			return string(AppendData(nil, r.Type, r.Data))
		}
		return ""
	}

	decodeTXTWire := func(data []byte) string {
		var out strings.Builder
		for i := 0; i < len(data); {
			n := int(data[i])
			i++
			out.Write(data[i : i+n])
			i += n
		}
		return out.String()
	}

	t.Run("Technitium SOA large integers, FQDNs without trailing dot, long TXT and CAA", func(t *testing.T) {
		longTXT := "v=DKIM1; k=rsa; p=" + strings.Repeat("A", 300) + "\tline2\nutf8-é\"\\"
		longCAA := "ca.example.org; account=" + strings.Repeat("x", 260) + "\tinfo"
		raw := `{
			"response": {
				"records": [
					{
						"name": "example.com",
						"type": "SOA",
						"ttl": 3600,
						"rData": {
							"primaryNameServer": "ns1.external-dns.net",
							"responsiblePerson": "hostmaster.external-dns.net",
							"serial": 2026122401,
							"refresh": 7200,
							"retry": 900,
							"expire": 1209600,
							"minimum": 1000000
						}
					},
					{"name": "www.example.com", "type": "CNAME", "ttl": 300, "rData": {"cname": "app.other.net"}},
					{"name": "example.com", "type": "MX", "ttl": 300, "rData": {"preference": 10, "exchange": "aspmx.l.google.com"}},
					{"name": "example.com", "type": "NS", "ttl": 3600, "rData": {"nameServer": "ns1.other-provider.net"}},
					{"name": "sub.example.com", "type": "DNAME", "ttl": 300, "rData": {"target": "target.other.net"}},
					{"name": "_sip._tcp.example.com", "type": "SRV", "ttl": 300, "rData": {"priority": 10, "weight": 20, "port": 5060, "target": "sip.other.net"}},
					{"name": "ptr.example.com", "type": "PTR", "ttl": 300, "rData": {"ptrName": "host.other.net"}},
					{"name": "dkim.example.com", "type": "TXT", "ttl": 300, "rData": {"text": ` + "`" + strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(longTXT, `\`, `\\`), `"`, `\"`), "\t", `\t`), "\n", `\n`) + "`" + `}},
					{"name": "example.com", "type": "CAA", "ttl": 300, "rData": {"flags": 0, "tag": "issue", "value": ` + "`" + strings.ReplaceAll(longCAA, "\t", `\t`) + "`" + `}}
				]
			}
		}`
		// Build valid JSON cleanly (Go raw strings above had backticks; re-encode with quotes).
		raw = strings.ReplaceAll(raw, "`", `"`)

		res, err := ImportZone(origin, []byte(raw), FormatTechnitium)
		if err != nil {
			t.Fatalf("ImportZone(Technitium): %v", err)
		}
		if got := firstText(findSet(t, res, "example.com.", TypeSOA)); got != "ns1.external-dns.net. hostmaster.external-dns.net. 2026122401 7200 900 1209600 1000000" {
			t.Errorf("Technitium SOA = %q", got)
		}
		if got := firstText(findSet(t, res, "www.example.com.", TypeCNAME)); got != "app.other.net." {
			t.Errorf("Technitium CNAME = %q, want app.other.net.", got)
		}
		if got := firstText(findSet(t, res, "example.com.", TypeMX)); got != "10 aspmx.l.google.com." {
			t.Errorf("Technitium MX = %q, want 10 aspmx.l.google.com.", got)
		}
		if got := firstText(findSet(t, res, "example.com.", TypeNS)); got != "ns1.other-provider.net." {
			t.Errorf("Technitium NS = %q, want ns1.other-provider.net.", got)
		}
		if got := firstText(findSet(t, res, "sub.example.com.", TypeDNAME)); got != "target.other.net." {
			t.Errorf("Technitium DNAME = %q, want target.other.net.", got)
		}
		if got := firstText(findSet(t, res, "_sip._tcp.example.com.", TypeSRV)); got != "10 20 5060 sip.other.net." {
			t.Errorf("Technitium SRV = %q, want 10 20 5060 sip.other.net.", got)
		}
		if got := firstText(findSet(t, res, "ptr.example.com.", TypePTR)); got != "host.other.net." {
			t.Errorf("Technitium PTR = %q, want host.other.net.", got)
		}
		txtSet := findSet(t, res, "dkim.example.com.", TypeTXT)
		for r := range txtSet.Records() {
			if got := decodeTXTWire(r.Data); got != longTXT {
				t.Errorf("Technitium TXT decoded = %q, want %q", got, longTXT)
			}
		}
		caaSet := findSet(t, res, "example.com.", TypeCAA)
		for r := range caaSet.Records() {
			// CAA wire format: flags(1) + tagLen(1) + tag("issue") + value bytes.
			gotVal := string(r.Data[2+len("issue"):])
			if gotVal != longCAA {
				t.Errorf("Technitium CAA value = %q, want %q", gotVal, longCAA)
			}
		}
	})

	t.Run("BIND relative $ORIGIN and RDATA relative names resolve against current $ORIGIN", func(t *testing.T) {
		zoneFile := `
$ORIGIN example.com.
@ IN SOA ns1 admin 1 3600 600 86400 300
@ IN NS ns1
$ORIGIN sub.example.com.
www IN CNAME app
@ IN MX 10 mail
$ORIGIN deep
leaf IN CNAME target
`
		res, err := ImportZone(origin, []byte(zoneFile), FormatBIND)
		if err != nil {
			t.Fatalf("ImportZone(BIND): %v", err)
		}
		if got := firstText(findSet(t, res, "www.sub.example.com.", TypeCNAME)); got != "app.sub.example.com." {
			t.Errorf("BIND $ORIGIN CNAME = %q, want app.sub.example.com.", got)
		}
		if got := firstText(findSet(t, res, "sub.example.com.", TypeMX)); got != "10 mail.sub.example.com." {
			t.Errorf("BIND $ORIGIN MX = %q, want 10 mail.sub.example.com.", got)
		}
		if got := firstText(findSet(t, res, "leaf.deep.sub.example.com.", TypeCNAME)); got != "target.deep.sub.example.com." {
			t.Errorf("BIND relative $ORIGIN CNAME = %q, want target.deep.sub.example.com.", got)
		}
	})

	t.Run("Cloudflare and Azure JSON quoting (>255B TXT, escapes, CAA) and external FQDNs", func(t *testing.T) {
		longTXT := "v=DKIM1; p=" + strings.Repeat("B", 380) + "\tcol\nnext-é"
		longCAA := "ca.other.net; note=" + strings.Repeat("z", 270) + "\tok"
		esc := func(s string) string {
			s = strings.ReplaceAll(s, `\`, `\\`)
			s = strings.ReplaceAll(s, `"`, `\"`)
			s = strings.ReplaceAll(s, "\t", `\t`)
			s = strings.ReplaceAll(s, "\n", `\n`)
			return s
		}

		cfRaw := `{"result": [
			{"name": "www.example.com", "type": "CNAME", "content": "app.other.net", "ttl": 300},
			{"name": "example.com", "type": "MX", "content": "aspmx.l.google.com", "priority": 10, "ttl": 300},
			{"name": "example.com", "type": "NS", "content": "ns1.other.net", "ttl": 300},
			{"name": "sub.example.com", "type": "DNAME", "content": "dest.other.net", "ttl": 300},
			{"name": "_sip._tcp.example.com", "type": "SRV", "content": "20 5060 sip.other.net", "priority": 10, "ttl": 300},
			{"name": "dkim.example.com", "type": "TXT", "content": "` + esc(longTXT) + `", "ttl": 300},
			{"name": "dkimq.example.com", "type": "TXT", "content": "\"` + esc(longTXT) + `\"", "ttl": 300},
			{"name": "example.com", "type": "CAA", "content": "0 issue \"` + esc(longCAA) + `\"", "data": {"flags": 0, "tag": "issue", "value": "` + esc(longCAA) + `"}, "ttl": 300}
		]}`
		cfRes, err := ImportZone(origin, []byte(cfRaw), FormatCloudflare)
		if err != nil {
			t.Fatalf("ImportZone(Cloudflare): %v", err)
		}
		if got := firstText(findSet(t, cfRes, "www.example.com.", TypeCNAME)); got != "app.other.net." {
			t.Errorf("Cloudflare CNAME = %q, want app.other.net.", got)
		}
		if got := firstText(findSet(t, cfRes, "example.com.", TypeMX)); got != "10 aspmx.l.google.com." {
			t.Errorf("Cloudflare MX = %q, want 10 aspmx.l.google.com.", got)
		}
		if got := firstText(findSet(t, cfRes, "example.com.", TypeNS)); got != "ns1.other.net." {
			t.Errorf("Cloudflare NS = %q, want ns1.other.net.", got)
		}
		if got := firstText(findSet(t, cfRes, "sub.example.com.", TypeDNAME)); got != "dest.other.net." {
			t.Errorf("Cloudflare DNAME = %q, want dest.other.net.", got)
		}
		if got := firstText(findSet(t, cfRes, "_sip._tcp.example.com.", TypeSRV)); got != "10 20 5060 sip.other.net." {
			t.Errorf("Cloudflare SRV = %q, want 10 20 5060 sip.other.net.", got)
		}
		for _, owner := range []string{"dkim.example.com.", "dkimq.example.com."} {
			s := findSet(t, cfRes, owner, TypeTXT)
			for r := range s.Records() {
				if got := decodeTXTWire(r.Data); got != longTXT {
					t.Errorf("Cloudflare TXT %s = %q, want %q", owner, got, longTXT)
				}
			}
		}
		cfCAA := findSet(t, cfRes, "example.com.", TypeCAA)
		for r := range cfCAA.Records() {
			if got := string(r.Data[2+len("issue"):]); got != longCAA {
				t.Errorf("Cloudflare CAA value = %q, want %q", got, longCAA)
			}
		}

		azRaw := `{"value": [
			{"name": "www", "type": "Microsoft.Network/dnszones/CNAME", "properties": {"TTL": 300, "CNAMERecord": {"cname": "app.other.net"}}},
			{"name": "@", "type": "Microsoft.Network/dnszones/MX", "properties": {"TTL": 300, "MXRecords": [{"preference": 10, "exchange": "aspmx.l.google.com"}]}},
			{"name": "@", "type": "Microsoft.Network/dnszones/NS", "properties": {"TTL": 300, "NSRecords": [{"nsdname": "ns1.other.net"}]}},
			{"name": "ptr", "type": "Microsoft.Network/dnszones/PTR", "properties": {"TTL": 300, "PTRRecords": [{"ptrdname": "host.other.net"}]}},
			{"name": "_sip._tcp", "type": "Microsoft.Network/dnszones/SRV", "properties": {"TTL": 300, "SRVRecords": [{"priority": 10, "weight": 20, "port": 5060, "target": "sip.other.net"}]}},
			{"name": "dkim", "type": "Microsoft.Network/dnszones/TXT", "properties": {"TTL": 300, "TXTRecords": [{"value": ["` + esc(longTXT) + `"]}]}},
			{"name": "@", "type": "Microsoft.Network/dnszones/CAA", "properties": {"TTL": 300, "caaRecords": [{"flags": 0, "tag": "issue", "value": "` + esc(longCAA) + `"}]}}
		]}`
		azRes, err := ImportZone(origin, []byte(azRaw), FormatAzure)
		if err != nil {
			t.Fatalf("ImportZone(Azure): %v", err)
		}
		if got := firstText(findSet(t, azRes, "www.example.com.", TypeCNAME)); got != "app.other.net." {
			t.Errorf("Azure CNAME = %q, want app.other.net.", got)
		}
		if got := firstText(findSet(t, azRes, "example.com.", TypeMX)); got != "10 aspmx.l.google.com." {
			t.Errorf("Azure MX = %q, want 10 aspmx.l.google.com.", got)
		}
		if got := firstText(findSet(t, azRes, "example.com.", TypeNS)); got != "ns1.other.net." {
			t.Errorf("Azure NS = %q, want ns1.other.net.", got)
		}
		if got := firstText(findSet(t, azRes, "ptr.example.com.", TypePTR)); got != "host.other.net." {
			t.Errorf("Azure PTR = %q, want host.other.net.", got)
		}
		if got := firstText(findSet(t, azRes, "_sip._tcp.example.com.", TypeSRV)); got != "10 20 5060 sip.other.net." {
			t.Errorf("Azure SRV = %q, want 10 20 5060 sip.other.net.", got)
		}
		azTXT := findSet(t, azRes, "dkim.example.com.", TypeTXT)
		for r := range azTXT.Records() {
			if got := decodeTXTWire(r.Data); got != longTXT {
				t.Errorf("Azure TXT = %q, want %q", got, longTXT)
			}
		}
		azCAA := findSet(t, azRes, "example.com.", TypeCAA)
		for r := range azCAA.Records() {
			if got := string(r.Data[2+len("issue"):]); got != longCAA {
				t.Errorf("Azure CAA value = %q, want %q", got, longCAA)
			}
		}
	})

	t.Run("Edge cases: Cloudflare CAA without data, SRV data, SOA/PTR/MX tabs, Technitium empty & SRV dot, trailing JSON", func(t *testing.T) {
		// Cloudflare CAA without data: quoted with \" \\ \n (must not double-escape), and unquoted with semicolon.
		wantQuotedCAA := "ca.example.org; note=\"x\"\\y\nline2"
		wantUnquotedCAA := "ca.example.org; account=123"
		cfRaw := `{"result": [
			{"name": "example.com", "type": "SOA", "content": "ns1.other.net hostmaster.other.net 2026122401 3600 600 86400 300", "ttl": 3600},
			{"name": "ptr.example.com", "type": "PTR", "content": "host.other.net", "ttl": 300},
			{"name": "mx2.example.com", "type": "MX", "content": "15\taspmx2.l.google.com", "priority": 15, "ttl": 300},
			{"name": "_xmpp._tcp.example.com", "type": "SRV", "content": "", "data": {"priority": 5, "weight": 10, "port": 5222, "target": "xmpp.other.net"}, "ttl": 300},
			{"name": "qtxt.example.com", "type": "TXT", "content": "say \"hi\" \\ bye", "ttl": 300},
			{"name": "qcaa.example.com", "type": "CAA", "content": "0 issue \"ca.example.org; note=\\\"x\\\"\\\\y\nline2\"   ", "ttl": 300},
			{"name": "ucaa.example.com", "type": "CAA", "content": "0 issue ca.example.org; account=123   ", "ttl": 300}
		]}`
		cfRes, err := ImportZone(origin, []byte(cfRaw), FormatCloudflare)
		if err != nil {
			t.Fatalf("ImportZone(Cloudflare edge cases): %v", err)
		}
		if got := firstText(findSet(t, cfRes, "example.com.", TypeSOA)); got != "ns1.other.net. hostmaster.other.net. 2026122401 3600 600 86400 300" {
			t.Errorf("Cloudflare SOA = %q", got)
		}
		if got := firstText(findSet(t, cfRes, "ptr.example.com.", TypePTR)); got != "host.other.net." {
			t.Errorf("Cloudflare PTR = %q, want host.other.net.", got)
		}
		if got := firstText(findSet(t, cfRes, "mx2.example.com.", TypeMX)); got != "15 aspmx2.l.google.com." {
			t.Errorf("Cloudflare tab MX = %q, want 15 aspmx2.l.google.com.", got)
		}
		if got := firstText(findSet(t, cfRes, "_xmpp._tcp.example.com.", TypeSRV)); got != "5 10 5222 xmpp.other.net." {
			t.Errorf("Cloudflare SRV data = %q, want 5 10 5222 xmpp.other.net.", got)
		}
		qtxt := findSet(t, cfRes, "qtxt.example.com.", TypeTXT)
		for r := range qtxt.Records() {
			if got := decodeTXTWire(r.Data); got != `say "hi" \ bye` {
				t.Errorf("Cloudflare TXT quotes/backslash = %q, want %q", got, `say "hi" \ bye`)
			}
		}
		qcaa := findSet(t, cfRes, "qcaa.example.com.", TypeCAA)
		for r := range qcaa.Records() {
			if got := string(r.Data[2+len("issue"):]); got != wantQuotedCAA {
				t.Errorf("Cloudflare quoted CAA without data = %q, want %q", got, wantQuotedCAA)
			}
		}
		ucaa := findSet(t, cfRes, "ucaa.example.com.", TypeCAA)
		for r := range ucaa.Records() {
			if got := string(r.Data[2+len("issue"):]); got != wantUnquotedCAA {
				t.Errorf("Cloudflare unquoted CAA without data = %q, want %q", got, wantUnquotedCAA)
			}
		}

		// Technitium empty records arrays, SRV target ".", and SPF->TXT conversion.
		for _, emptyDoc := range []string{`{"response":{"records":[]}}`, `{"records":[]}`} {
			res, err := ImportZone(origin, []byte(emptyDoc), FormatTechnitium)
			if err != nil || len(res.RRsets) != 0 {
				t.Fatalf("Technitium empty %s: err=%v len=%d", emptyDoc, err, len(res.RRsets))
			}
		}
		techEdge := `{"records": [
			{"name": "_none._tcp.example.com", "type": "SRV", "ttl": 300, "rData": {"priority": 0, "weight": 0, "port": 0, "target": "."}},
			{"name": "example.com", "type": "SPF", "ttl": 300, "rData": {"text": "v=spf1 -all"}}
		]}`
		techRes, err := ImportZone(origin, []byte(techEdge), FormatTechnitium)
		if err != nil {
			t.Fatalf("ImportZone(Technitium edge): %v", err)
		}
		if got := firstText(findSet(t, techRes, "_none._tcp.example.com.", TypeSRV)); got != "0 0 0 ." {
			t.Errorf("Technitium SRV dot = %q, want 0 0 0 .", got)
		}
		spfSet := findSet(t, techRes, "example.com.", TypeTXT)
		for r := range spfSet.Records() {
			if got := decodeTXTWire(r.Data); got != "v=spf1 -all" {
				t.Errorf("Technitium SPF->TXT = %q, want v=spf1 -all", got)
			}
		}

		// Trailing JSON garbage must be rejected in both Cloudflare and Technitium.
		if _, err := ImportZone(origin, []byte(`{"result":[]} trailing`), FormatCloudflare); err == nil {
			t.Error("Cloudflare accepted trailing JSON garbage")
		}
		if _, err := ImportZone(origin, []byte(`{"result":[]}{"extra":1}`), FormatCloudflare); err == nil {
			t.Error("Cloudflare accepted concatenated JSON objects")
		}
		if _, err := ImportZone(origin, []byte(`{"records":[]} trailing`), FormatTechnitium); err == nil {
			t.Error("Technitium accepted trailing JSON garbage")
		}
		if _, err := ImportZone(origin, []byte(`{"records":[]}{"extra":1}`), FormatTechnitium); err == nil {
			t.Error("Technitium accepted concatenated JSON objects")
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

func TestExportBINDWithMetaMultipleRRSIGs(t *testing.T) {
	origin, err := ParseName("example.com.")
	if err != nil {
		t.Fatal(err)
	}
	makeSig := func(covered Type, ttl uint32) RRset {
		var rd []byte
		rd = binary.BigEndian.AppendUint16(rd, uint16(covered))
		rd = append(rd, 13, 2)
		rd = binary.BigEndian.AppendUint32(rd, ttl)
		rd = binary.BigEndian.AppendUint32(rd, 1800000000)
		rd = binary.BigEndian.AppendUint32(rd, 1700000000)
		rd = binary.BigEndian.AppendUint16(rd, 12345)
		rd = origin.AppendWire(rd)
		rd = append(rd, make([]byte, 64)...)
		rrs, err := NewRRset(origin, TypeRRSIG, ttl, [][]byte{rd})
		if err != nil {
			t.Fatal(err)
		}
		return rrs
	}
	soa, _ := ParseRRset(origin, TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, origin)
	ns, _ := ParseRRset(origin, TypeNS, 7200, []string{"ns1.example.com."}, origin)
	sigDNSKEY := makeSig(TypeDNSKEY, 86400)
	sigA := makeSig(TypeA, 300)
	sigSOA := makeSig(TypeSOA, 3600)

	out := string(ExportBINDWithMeta(origin, []ImportedRRset{
		{RRset: sigDNSKEY},
		{RRset: soa},
		{RRset: sigSOA},
		{RRset: ns},
		{RRset: sigA},
	}))
	idxA := strings.Index(out, "example.com.\t300\tIN\tRRSIG\tA ")
	idxSOA := strings.Index(out, "example.com.\t3600\tIN\tRRSIG\tSOA ")
	idxDNSKEY := strings.Index(out, "example.com.\t86400\tIN\tRRSIG\tDNSKEY ")
	if idxA < 0 || idxSOA < 0 || idxDNSKEY < 0 || idxA >= idxSOA || idxSOA >= idxDNSKEY {
		t.Fatalf("expected deterministic per-covered-type RRSIG ordering with distinct TTLs, got:\n%s", out)
	}
	if rrsetRRSIGCoveredType(soa) != 0 {
		t.Fatal("expected 0 covered type for non-RRSIG")
	}
}

func TestWave2AImportZoneFixes(t *testing.T) {
	origin := mustName(t, "example.com.")

	t.Run("BIND comment metadata rejects prose starting with disabled", func(t *testing.T) {
		cases := []struct {
			comment      string
			wantDisabled bool
			wantText     string
		}{
			{"", false, ""},
			{"disabled", true, ""},
			{"DISABLED", true, ""},
			{"disabled comment: staging node", true, "staging node"},
			{"comment: staging node", false, "staging node"},
			{"comment: disabled in prod", false, "disabled in prod"},
			{"disabled; comment: staging node", true, "staging node"},
			{"disabled; staging note", true, "staging note"},
			{"disabled; expires=2027-01-01", true, ""},
			{"disabled expires=2027-01-01", true, ""},
			{"disabled expires=2027-01-01 comment: maint", true, "maint"},
			{"disabled due to migration", false, ""},
			{"not disabled", false, ""},
			{"ipv6 disabled on host", false, ""},
			{"disabled-node", false, ""},
			{"disabled=false", false, ""},
			{"uncomment: not a tag", false, ""},
			{"disabled due to migration; comment: ticket 42", false, "ticket 42"},
			{"\u0130 comment: unicode prefix", false, "unicode prefix"},
		}
		for _, tc := range cases {
			gotDis, gotText := parseBINDCommentMeta(tc.comment)
			if gotDis != tc.wantDisabled || gotText != tc.wantText {
				t.Errorf("parseBINDCommentMeta(%q) = (%v, %q), want (%v, %q)",
					tc.comment, gotDis, gotText, tc.wantDisabled, tc.wantText)
			}
		}

		zoneFile := `
$ORIGIN example.com.
@ IN SOA ns1 admin 1 3600 600 86400 300
@ IN NS ns1
keep IN A 192.0.2.1 ; disabled due to migration
off1 IN A 192.0.2.2 ; disabled
off2 IN A 192.0.2.3 ; disabled; temp hold
off3 IN A 192.0.2.4 ; disabled expires=2027-01-01
`
		res, err := ImportZone(origin, []byte(zoneFile), FormatBIND)
		if err != nil {
			t.Fatalf("ImportZone(BIND): %v", err)
		}
		got := map[string]ImportedRRset{}
		for _, it := range res.RRsets {
			if it.RRset.Type == TypeA {
				got[it.RRset.Name.String()] = it
			}
		}
		if got["keep.example.com."].Disabled {
			t.Error("prose comment '; disabled due to migration' falsely disabled record")
		}
		if !got["off1.example.com."].Disabled {
			t.Error("'; disabled' should disable record")
		}
		if !got["off2.example.com."].Disabled || got["off2.example.com."].Comment != "temp hold" {
			t.Errorf("'; disabled; temp hold' got %+v", got["off2.example.com."])
		}
		if !got["off3.example.com."].Disabled {
			t.Error("'; disabled expires=...' should disable record")
		}
	})

	t.Run("Canonical case-insensitive dedup avoids DuplicateError", func(t *testing.T) {
		zoneFile := `
$ORIGIN example.com.
@ IN SOA ns1 admin 1 3600 600 86400 300
@ IN NS NS1.EXAMPLE.COM.
@ IN NS ns1.example.com.
@ IN NS Ns2.Example.Com.
@ IN MX 10 MAIL.Example.Com.
@ IN MX 10 mail.example.com.
`
		res, err := ImportZone(origin, []byte(zoneFile), FormatBIND)
		if err != nil {
			t.Fatalf("ImportZone with case-differing duplicates failed: %v", err)
		}
		for _, it := range res.RRsets {
			if it.RRset.Type == TypeNS && it.RRset.Len() != 2 {
				t.Fatalf("NS count = %d, want 2 after canonical dedup", it.RRset.Len())
			}
			if it.RRset.Type == TypeMX && it.RRset.Len() != 1 {
				t.Fatalf("MX count = %d, want 1 after canonical dedup", it.RRset.Len())
			}
		}
	})

	t.Run("Azure empty targetResource does not skip regular records", func(t *testing.T) {
		raw := `{"value": [
			{"name": "www", "type": "Microsoft.Network/dnszones/A", "properties": {"TTL": 300, "targetResource": {}, "ARecords": [{"ipv4Address": "192.0.2.10"}]}},
			{"name": "emptyid", "type": "Microsoft.Network/dnszones/A", "properties": {"TTL": 300, "targetResource": {"id": ""}, "ARecords": [{"ipv4Address": "192.0.2.11"}]}},
			{"name": "alias", "type": "Microsoft.Network/dnszones/A", "properties": {"TTL": 300, "targetResource": {"id": "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/publicIPAddresses/ip1"}}}
		]}`
		res, err := ImportZone(origin, []byte(raw), FormatAzure)
		if err != nil {
			t.Fatalf("ImportZone(Azure): %v", err)
		}
		if len(res.RRsets) != 2 || res.Skipped != 1 {
			t.Fatalf("Azure empty targetResource: rrsets=%d skipped=%d warnings=%+v", len(res.RRsets), res.Skipped, res.Warnings)
		}
	})

	t.Run("Technitium structured DS/TLSA/SSHFP/SVCB/HTTPS/URI/NAPTR and unmappable warning", func(t *testing.T) {
		sha256Hex := strings.Repeat("ab", 32)
		sha1Hex := strings.Repeat("cd", 20)
		raw := `{"response": {"records": [
			{"name": "sub.example.com", "type": "DS", "ttl": 3600, "rData": {"keyTag": 12345, "algorithm": "ECDSAP256SHA256 (13)", "digestType": "SHA256", "digest": "` + sha256Hex + `"}},
			{"name": "_443._tcp.example.com", "type": "TLSA", "ttl": 3600, "rData": {"certificateUsage": "DANE-EE", "selector": "SPKI", "matchingType": "SHA2-256", "certificateAssociationData": "` + sha256Hex + `"}},
			{"name": "host.example.com", "type": "SSHFP", "ttl": 3600, "rData": {"algorithm": "Ed25519", "fpType": "SHA-1", "fingerprint": "` + sha1Hex + `"}},
			{"name": "_svc.example.com", "type": "SVCB", "ttl": 300, "rData": {"svcPriority": 1, "svcTargetName": "svc.other.net", "svcParams": {"alpn": ["h2", "h3"], "port": 8443, "no-default-alpn": ""}}},
			{"name": "example.com", "type": "HTTPS", "ttl": 300, "rData": {"svcPriority": 1, "svcTargetName": ".", "svcParams": "alpn|h2,h3|port|443"}},
			{"name": "alias.example.com", "type": "HTTPS", "ttl": 300, "rData": {"svcPriority": 0, "svcTargetName": "cdn.other.net"}},
			{"name": "_http._tcp.example.com", "type": "URI", "ttl": 300, "rData": {"priority": 10, "weight": 1, "uri": "https://example.com/path"}},
			{"name": "sip.example.com", "type": "NAPTR", "ttl": 300, "rData": {"order": 100, "preference": 10, "flags": "S", "services": "SIP+D2U", "regexp": "", "replacement": "_sip._udp.other.net"}},
			{"name": "loc.example.com", "type": "LOC", "ttl": 300, "rData": {"latitude": 12.34}},
			{"name": "badsvcb.example.com", "type": "SVCB", "ttl": 300, "rData": {"svcPriority": 1, "svcTargetName": ".", "svcParams": "alpn|h2|dangling"}},
			{"name": "example.com", "type": "DNSKEY", "ttl": 3600, "rData": {"flags": 257}}
		]}}`
		res, err := ImportZone(origin, []byte(raw), FormatTechnitium)
		if err != nil {
			t.Fatalf("ImportZone(Technitium): %v", err)
		}
		if len(res.RRsets) != 8 {
			t.Fatalf("Technitium imported %d RRsets, want 8 (warnings: %+v)", len(res.RRsets), res.Warnings)
		}
		// LOC + malformed SVCB + DNSKEY = 3 skipped with warnings, no hard error.
		if res.Skipped != 3 || len(res.Warnings) != 3 {
			t.Fatalf("Technitium skipped=%d warnings=%+v, want 3", res.Skipped, res.Warnings)
		}
		byKey := map[string]string{}
		for _, it := range res.RRsets {
			for r := range it.RRset.Records() {
				byKey[it.RRset.Name.String()+" "+it.RRset.Type.String()] = string(AppendData(nil, r.Type, r.Data))
			}
		}
		if got := byKey["_svc.example.com. SVCB"]; !strings.HasPrefix(got, "1 svc.other.net. ") || !strings.Contains(got, `alpn="h2,h3"`) || !strings.Contains(got, "no-default-alpn") || !strings.Contains(got, "port=8443") {
			t.Errorf("Technitium SVCB = %q", got)
		}
		if got := byKey["example.com. HTTPS"]; got != `1 . alpn="h2,h3" port=443` {
			t.Errorf("Technitium HTTPS = %q", got)
		}
		if got := byKey["alias.example.com. HTTPS"]; got != "0 cdn.other.net." {
			t.Errorf("Technitium HTTPS alias = %q", got)
		}
		if got := byKey["sip.example.com. NAPTR"]; got != `100 10 "S" "SIP+D2U" "" _sip._udp.other.net.` {
			t.Errorf("Technitium NAPTR = %q", got)
		}
		if got := byKey["_http._tcp.example.com. URI"]; got != `10 1 "https://example.com/path"` {
			t.Errorf("Technitium URI = %q", got)
		}
		if got := byKey["sub.example.com. DS"]; got != "12345 13 2 "+sha256Hex {
			t.Errorf("Technitium DS = %q", got)
		}
		if got := byKey["_443._tcp.example.com. TLSA"]; got != "3 1 1 "+sha256Hex {
			t.Errorf("Technitium TLSA = %q", got)
		}
		if got := byKey["host.example.com. SSHFP"]; got != "4 1 "+sha1Hex {
			t.Errorf("Technitium SSHFP = %q", got)
		}
	})

	t.Run("Cloudflare SVCB and HTTPS ensureFQDN except dot target", func(t *testing.T) {
		raw := `{"result": [
			{"name": "example.com", "type": "HTTPS", "content": "1 . alpn=\"h2,h3\"", "ttl": 300},
			{"name": "app.example.com", "type": "HTTPS", "content": "1 svc.other.net alpn=\"h2\" key65280=\"hello world\"", "ttl": 300},
			{"name": "alias.example.com", "type": "HTTPS", "content": "0 target.other.net", "ttl": 300},
			{"name": "_svc.example.com", "type": "SVCB", "content": "", "data": {"priority": 2, "target": "ep.other.net", "value": "port=8443"}, "ttl": 300},
			{"name": "_self.example.com", "type": "SVCB", "content": "", "data": {"priority": 1, "target": ".", "value": "port=443"}, "ttl": 300}
		]}`
		res, err := ImportZone(origin, []byte(raw), FormatCloudflare)
		if err != nil {
			t.Fatalf("ImportZone(Cloudflare SVCB/HTTPS): %v", err)
		}
		byKey := map[string]string{}
		for _, it := range res.RRsets {
			for r := range it.RRset.Records() {
				byKey[it.RRset.Name.String()+" "+it.RRset.Type.String()] = string(AppendData(nil, r.Type, r.Data))
			}
		}
		if got := byKey["example.com. HTTPS"]; got != `1 . alpn="h2,h3"` {
			t.Errorf("Cloudflare HTTPS dot target = %q", got)
		}
		if got := byKey["app.example.com. HTTPS"]; got != `1 svc.other.net. alpn="h2" key65280="hello world"` {
			t.Errorf("Cloudflare HTTPS external target = %q", got)
		}
		if got := byKey["alias.example.com. HTTPS"]; got != "0 target.other.net." {
			t.Errorf("Cloudflare HTTPS alias target = %q", got)
		}
		if got := byKey["_svc.example.com. SVCB"]; got != "2 ep.other.net. port=8443" {
			t.Errorf("Cloudflare SVCB data target = %q", got)
		}
		if got := byKey["_self.example.com. SVCB"]; got != "1 . port=443" {
			t.Errorf("Cloudflare SVCB dot target = %q", got)
		}
	})

	t.Run("parseBINDTTL rejects empty string and uint64 overflows", func(t *testing.T) {
		bad := []string{
			"",
			"2147483648",
			"18446744073709551616",
			"99999999999999999999999999999",
			"30494267801577w",
			"3551w",
			"18446744073709551615s1s",
			"2147483647s1s",
			"2147483647s1",
			"s",
			"1x",
		}
		for _, s := range bad {
			if v, err := parseBINDTTL(s); !errors.Is(err, ErrTTL) {
				t.Errorf("parseBINDTTL(%q) = (%d, %v), want ErrTTL", s, v, err)
			}
		}
		good := map[string]uint32{
			"0":          0,
			"3600":       3600,
			"2147483647": MaxTTL,
			"1w2d3h4m5s": 604800 + 2*86400 + 3*3600 + 4*60 + 5,
			"1h30":       3630,
			"3550w":      3550 * 604800,
		}
		for s, want := range good {
			got, err := parseBINDTTL(s)
			if err != nil || got != want {
				t.Errorf("parseBINDTTL(%q) = (%d, %v), want (%d, nil)", s, got, err, want)
			}
		}
	})
}
