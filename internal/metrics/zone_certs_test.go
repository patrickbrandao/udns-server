package metrics

import (
	"bytes"
	"math"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestZoneCertCollectorDefaultAndPerZoneAndInhibitZero(t *testing.T) {
	sample := func() ZoneCertStats {
		return ZoneCertStats{
			ByStatus: map[string]int{
				"active":                4,
				"waiting_delegation":    1,
				"caa_blocked":           2,
				"paused_record_deleted": 1,
				"error":                 -3, // negative clamped to 0
			},
			ZoneExpiry: []ZoneCertExpirySample{
				{Zone: "b.example.", Seconds: 86400},
				{Zone: "a.example", Seconds: 3600},
				{Zone: "a.example.", Seconds: 1800}, // duplicate zone: takes min
				{Zone: "bad.nan", Seconds: math.NaN()},
				{Zone: "bad.inf", Seconds: math.Inf(1)},
			},
			Issuance: []ZoneCertIssuanceSample{
				{Profile: "letsencrypt", Result: "success", Count: 5},
				{Profile: "LetsEncrypt", Result: "success", Count: 2}, // normalized & aggregated
				{Profile: "step-ca", Result: "caa_blocked", Count: 1},
				{Profile: "step-ca", Result: "delegation_waiting", Count: 0},
				{Profile: "bad profile!", Result: "success", Count: 99}, // rejected
				{Profile: "letsencrypt", Result: "unknown", Count: 99},  // rejected
			},
			DelegationChecks: []ZoneCertDelegationCheckSample{
				{Mode: "iterative", Result: "ok", Count: 10},
				{Mode: "resolvers", Result: "not_delegated", Count: 3},
				{Mode: "iterative", Result: "error", Count: 0},
				{Mode: "disabled", Result: "ok", Count: 5}, // rejected
			},
			Downloads: []ZoneCertDownloadSample{
				{Artifact: "fullchain.pem", Status: "200", Count: 12},
				{Artifact: "fullchain.pem", Status: "304", Count: 42},
				{Artifact: "privkey.pem", Status: "200", Count: 4},
				{Artifact: "bundle", Status: "304", Count: 9},
				{Artifact: "SHA256SUMS", Status: "200", Count: 0},
				{Artifact: "evil.txt", Status: "200", Count: 7},    // rejected
				{Artifact: "cert.pem", Status: "999", Count: 7},    // rejected
				{Artifact: "cert.pem", Status: "2000", Count: 7},   // rejected
				{Artifact: "cert.pem", Status: "notnum", Count: 7}, // rejected
			},
		}
	}

	// 1. Default mode: global aggregate expiry (no zone label), all 8 statuses emitted.
	var buf bytes.Buffer
	w := NewWriter(&buf)
	ZoneCertCollector(sample).Collect(w)
	if err := w.Err(); err != nil {
		t.Fatalf("default Writer.Err() = %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		`udns_zone_certificates_total{status="active"} 4`,
		`udns_zone_certificates_total{status="waiting_delegation"} 1`,
		`udns_zone_certificates_total{status="issuing"} 0`,
		`udns_zone_certificates_total{status="renewing"} 0`,
		`udns_zone_certificates_total{status="caa_blocked"} 2`,
		`udns_zone_certificates_total{status="error"} 0`,
		`udns_zone_certificates_total{status="disabled"} 0`,
		`udns_zone_certificates_total{status="paused_record_deleted"} 1`,
		"udns_zone_certificate_expiry_seconds 1800\n",
		`udns_zone_certificate_issuance_total{profile="letsencrypt",result="success"} 7`,
		`udns_zone_certificate_issuance_total{profile="step-ca",result="caa_blocked"} 1`,
		`udns_zone_certificate_issuance_total{profile="step-ca",result="delegation_waiting"} 0`,
		`udns_zone_certificate_delegation_checks_total{mode="iterative",result="ok"} 10`,
		`udns_zone_certificate_delegation_checks_total{mode="resolvers",result="not_delegated"} 3`,
		`udns_zone_certificate_delegation_checks_total{mode="iterative",result="error"} 0`,
		`udns_zone_certificate_downloads_total{artifact="fullchain.pem",status="200"} 12`,
		`udns_zone_certificate_downloads_total{artifact="fullchain.pem",status="304"} 42`,
		`udns_zone_certificate_downloads_total{artifact="privkey.pem",status="200"} 4`,
		`udns_zone_certificate_downloads_total{artifact="bundle",status="304"} 9`,
		`udns_zone_certificate_downloads_total{artifact="SHA256SUMS",status="200"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("default output missing %q:\n%s", want, out)
		}
	}
	for _, forbid := range []string{`zone="`, `evil.txt`, `bad profile`, `disabled`, `999`} {
		// Note: "disabled" appears as status="disabled", so check mode="disabled" specifically.
		if forbid == "disabled" {
			if strings.Contains(out, `mode="disabled"`) {
				t.Errorf("output must not contain mode=disabled:\n%s", out)
			}
			continue
		}
		if strings.Contains(out, forbid) {
			t.Errorf("default output must not contain %q:\n%s", forbid, out)
		}
	}

	// 2. PerZone + InhibitZero mode.
	buf.Reset()
	w = NewWriter(&buf)
	ZoneCertCollectorWithOptions(sample, ZoneCertCollectorOptions{PerZone: true, InhibitZero: true}).Collect(w)
	if err := w.Err(); err != nil {
		t.Fatalf("PerZone+InhibitZero Writer.Err() = %v", err)
	}
	pzOut := buf.String()
	for _, want := range []string{
		`udns_zone_certificates_total{status="active"} 4`,
		`udns_zone_certificate_expiry_seconds{zone="a.example"} 1800`,
		`udns_zone_certificate_expiry_seconds{zone="b.example"} 86400`,
		`udns_zone_certificate_downloads_total{artifact="fullchain.pem",status="304"} 42`,
	} {
		if !strings.Contains(pzOut, want) {
			t.Errorf("PerZone+InhibitZero output missing %q:\n%s", want, pzOut)
		}
	}
	for _, forbid := range []string{
		`status="issuing"`,
		`status="renewing"`,
		`status="error"`,
		`status="disabled"`,
		`result="delegation_waiting"`,
		`mode="iterative",result="error"`,
		`artifact="SHA256SUMS"`,
	} {
		if strings.Contains(pzOut, forbid) {
			t.Errorf("InhibitZero output must omit zero series %q:\n%s", forbid, pzOut)
		}
	}

	// 3. HasMinExpiry without ZoneExpiry works in global mode and omits in PerZone mode.
	minOnly := func() ZoneCertStats {
		return ZoneCertStats{HasMinExpiry: true, MinExpirySeconds: 43200}
	}
	buf.Reset()
	w = NewWriter(&buf)
	ZoneCertCollector(minOnly).Collect(w)
	if err := w.Err(); err != nil || !strings.Contains(buf.String(), "udns_zone_certificate_expiry_seconds 43200\n") {
		t.Fatalf("HasMinExpiry global: err=%v out=%s", w.Err(), buf.String())
	}
	buf.Reset()
	w = NewWriter(&buf)
	ZoneCertCollectorWithOptions(minOnly, ZoneCertCollectorOptions{PerZone: true}).Collect(w)
	if err := w.Err(); err != nil || strings.Contains(buf.String(), "udns_zone_certificate_expiry_seconds") {
		t.Fatalf("PerZone with no zone samples should omit expiry family: err=%v out=%s", w.Err(), buf.String())
	}

	// 4. Empty stats omits udns_zone_certificate_expiry_seconds; nil stats is a safe no-op.
	buf.Reset()
	w = NewWriter(&buf)
	ZoneCertCollector(func() ZoneCertStats { return ZoneCertStats{} }).Collect(w)
	if err := w.Err(); err != nil || strings.Contains(buf.String(), "udns_zone_certificate_expiry_seconds") {
		t.Fatalf("empty stats should omit expiry: err=%v out=%s", w.Err(), buf.String())
	}
	buf.Reset()
	w = NewWriter(&buf)
	ZoneCertCollector(nil).Collect(w)
	if err := w.Err(); err != nil || buf.Len() != 0 {
		t.Fatalf("nil stats collector: err=%v buf=%q", w.Err(), buf.String())
	}
}

func TestZoneCertMetricsRecorderAndConcurrency(t *testing.T) {
	// Nil receiver is safe.
	var nilRec *ZoneCertMetrics
	if nilRec.RecordIssuance("letsencrypt", "success") ||
		nilRec.RecordDelegationCheck("iterative", "ok") ||
		nilRec.RecordDownload("cert.pem", 200) {
		t.Fatal("nil recorder must return false")
	}
	_ = nilRec.Snapshot(nil)

	rec := NewZoneCertMetrics()

	// Label validation checks (specs/025 §5: ^[a-z0-9][a-z0-9_-]{0,62}$).
	if rec.RecordIssuance("", "success") || rec.RecordIssuance("-bad", "success") ||
		rec.RecordIssuance("_bad", "success") || rec.RecordIssuance("step.ca", "success") ||
		rec.RecordIssuance(strings.Repeat("a", 64), "success") || rec.RecordIssuance("le", "bogus") {
		t.Fatal("invalid RecordIssuance calls must return false")
	}
	if !rec.RecordIssuance(strings.Repeat("a", 63), "success") {
		t.Fatal("63-char valid profile label must succeed")
	}
	if rec.RecordDelegationCheck("disabled", "ok") || rec.RecordDelegationCheck("iterative", "bogus") {
		t.Fatal("invalid RecordDelegationCheck calls must return false")
	}
	if rec.RecordDownload("other.pem", 200) || rec.RecordDownload("cert.pem", 99) || rec.RecordDownload("cert.pem", 600) {
		t.Fatal("invalid RecordDownload calls must return false")
	}

	// Cardinality cap on issuance series (maxIssuanceSeries = 256):
	// distinct (profile, result) pairs beyond 256 are ignored, while existing pairs keep incrementing.
	capped := NewZoneCertMetrics()
	for i := range maxIssuanceSeries {
		p := "p" + strconv.Itoa(i)
		if !capped.RecordIssuance(p, "success") {
			t.Fatalf("RecordIssuance(%s) within cap failed", p)
		}
	}
	if capped.RecordIssuance("overflow-profile", "success") {
		t.Fatal("RecordIssuance beyond maxIssuanceSeries must return false")
	}
	if !capped.RecordIssuance("p0", "success") {
		t.Fatal("existing issuance series must still increment when at cap")
	}
	snap := capped.Snapshot(nil)
	if len(snap.Issuance) != maxIssuanceSeries {
		t.Fatalf("len(Snapshot.Issuance) = %d, want %d", len(snap.Issuance), maxIssuanceSeries)
	}
	// Collector also enforces the cardinality cap on direct stats slices.
	many := make([]ZoneCertIssuanceSample, 0, maxIssuanceSeries+10)
	for i := range maxIssuanceSeries + 10 {
		many = append(many, ZoneCertIssuanceSample{Profile: "c" + strconv.Itoa(i), Result: "error", Count: 1})
	}
	var capBuf bytes.Buffer
	capW := NewWriter(&capBuf)
	ZoneCertCollector(func() ZoneCertStats { return ZoneCertStats{Issuance: many} }).Collect(capW)
	if err := capW.Err(); err != nil {
		t.Fatalf("capped collector err = %v", err)
	}
	if gotLines := strings.Count(capBuf.String(), `udns_zone_certificate_issuance_total{`); gotLines != maxIssuanceSeries {
		t.Fatalf("collector emitted %d issuance series, want %d", gotLines, maxIssuanceSeries)
	}

	// Concurrent updates + concurrent scrapes under -race.
	gauges := func() ZoneCertGaugeSnapshot {
		return ZoneCertGaugeSnapshot{
			ByStatus:   map[string]int{"active": 2, "renewing": 1},
			ZoneExpiry: []ZoneCertExpirySample{{Zone: "example.com.", Seconds: 7200}},
		}
	}
	col := rec.Collector(gauges, ZoneCertCollectorOptions{})

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				rec.RecordIssuance("LetsEncrypt", "success")
				rec.RecordIssuance("step-ca", "error")
				rec.RecordDelegationCheck("iterative", "ok")
				rec.RecordDelegationCheck("resolvers", "not_delegated")
				rec.RecordDownload("privkey.pem", 200)
				rec.RecordDownload("fullchain.pem", 304)
				rec.RecordDownload("managed_key", 403)
				var b bytes.Buffer
				w := NewWriter(&b)
				col.Collect(w)
				if err := w.Err(); err != nil {
					t.Errorf("concurrent Collect err = %v", err)
				}
			}
		}()
	}
	wg.Wait()

	reg := NewRegistry()
	reg.Register(col)
	var out bytes.Buffer
	if err := reg.Gather(&out); err != nil {
		t.Fatalf("Registry.Gather: %v", err)
	}
	text := out.String()
	for _, want := range []string{
		`udns_zone_certificates_total{status="active"} 2`,
		`udns_zone_certificates_total{status="renewing"} 1`,
		"udns_zone_certificate_expiry_seconds 7200\n",
		`udns_zone_certificate_issuance_total{profile="letsencrypt",result="success"} 400`,
		`udns_zone_certificate_issuance_total{profile="step-ca",result="error"} 400`,
		`udns_zone_certificate_delegation_checks_total{mode="iterative",result="ok"} 400`,
		`udns_zone_certificate_delegation_checks_total{mode="resolvers",result="not_delegated"} 400`,
		`udns_zone_certificate_downloads_total{artifact="privkey.pem",status="200"} 400`,
		`udns_zone_certificate_downloads_total{artifact="fullchain.pem",status="304"} 400`,
		`udns_zone_certificate_downloads_total{artifact="managed_key",status="403"} 400`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("gathered metrics missing %q:\n%s", want, text)
		}
	}
}
