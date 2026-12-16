package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestParseAndDiffMetrics(t *testing.T) {
	beforeText := `
# HELP udns_dnssec_zones Zones
udns_dnssec_zones{state="signed"} 500
udns_dnssec_pending_signatures 0
udns_dns_answer_seconds_bucket{transport="udp",le="0.00001"} 10
udns_dns_answer_seconds_bucket{transport="udp",le="0.0001"} 90
udns_dns_answer_seconds_bucket{transport="udp",le="0.001"} 100
udns_dns_answer_seconds_bucket{transport="udp",le="0.005"} 100
udns_dns_answer_seconds_bucket{transport="udp",le="+Inf"} 100
udns_dns_answer_seconds_sum{transport="udp"} 0.005
udns_dns_answer_seconds_count{transport="udp"} 100
udns_dns_answers_total{transport="udp",type="A",rcode="NOERROR"} 100
udns_dns_limited_answers_total{action="dropped"} 0
`
	afterText := `
udns_dnssec_zones{state="signed"} 500
udns_dnssec_pending_signatures 0
udns_dns_answer_seconds_bucket{transport="udp",le="0.00001"} 110
udns_dns_answer_seconds_bucket{transport="udp",le="0.0001"} 1080
udns_dns_answer_seconds_bucket{transport="udp",le="0.001"} 1095
udns_dns_answer_seconds_bucket{transport="udp",le="0.005"} 1100
udns_dns_answer_seconds_bucket{transport="udp",le="+Inf"} 1100
udns_dns_answer_seconds_sum{transport="udp"} 0.025
udns_dns_answer_seconds_count{transport="udp"} 1100
udns_dns_answers_total{transport="udp",type="A",rcode="NOERROR"} 1100
udns_dns_answers_total{transport="udp",type="A",rcode="SERVFAIL"} 0
udns_dns_limited_answers_total{action="dropped"} 0
`
	before := parseMetrics(beforeText)
	after := parseMetrics(afterText)
	if before.signedZones != 500 || before.pendingSigs != 0 {
		t.Fatalf("unexpected DNSSEC gauges: %+v", before)
	}
	diff := diffDNSStats(before, after)
	if diff.count != 1000 {
		t.Fatalf("count = %d, want 1000", diff.count)
	}
	if diff.meanUS < 19.9 || diff.meanUS > 20.1 {
		t.Fatalf("meanUS = %.2f, want ~20.0", diff.meanUS)
	}
	if diff.pctLE5ms != 100 {
		t.Fatalf("pctLE5ms = %.2f, want 100", diff.pctLE5ms)
	}
	if diff.p99MS <= 0 || diff.p99MS > 1.0 {
		t.Fatalf("p99MS = %.4f, want in (0, 1.0]", diff.p99MS)
	}
	if diff.servfail != 0 || diff.limited != 0 {
		t.Fatalf("unexpected errors: servfail=%d limited=%d", diff.servfail, diff.limited)
	}
}

func TestEvalResultSLAAndRegression(t *testing.T) {
	base := benchResult{
		Scenario:          "zones500-1g-mixed",
		WithAPI:           true,
		DNSQueries:        105000,
		DNSAchievedQPS:    10500,
		DNSServerCount:    105000,
		DNSServerMeanUS:   16.0,
		DNSServerPctLE5MS: 100.0,
		DNSServerP99MS:    0.20,
		APIReads:          400,
		APIReadP50MS:      2.5,
		APIReadP99MS:      12.0,
		APIWrites:         80,
		APIWriteP50MS:     7.0,
		APIWriteP99MS:     20.0,
		APIWriteVerified:  20,
		Logins:            16,
		Probe: probeResult{
			Samples:           500,
			RefUnitUS:         60.0,
			MachineSleepP50MS: 0.5,
			MachineSleepP99MS: 1.2,
		},
		DNSRatio:      16.0 / 60.0,
		APIReadRatio:  2500.0 / 60.0,
		APIWriteRatio: 7000.0 / 60.0,
	}
	th := thresholds{
		minQPS:           10000,
		maxDNSP99MS:      5.0,
		maxAPIReadP99MS:  100.0,
		maxAPIWriteP99MS: 300.0,
		maxDNSRatio:      0.45,  // ~1.68x of clean 0.267 -> catches 2x (0.533)
		maxReadRatio:     70.0,  // ~1.68x of clean 41.7 -> catches 2x (83.3)
		maxWriteRatio:    200.0, // ~1.71x of clean 116.7 -> catches 2x (233.3)
	}
	if err := evalResult(base, th); err != nil {
		t.Fatalf("clean baseline must pass: %v", err)
	}

	// External slowness: machine is 2x slower (BOTH server and in-run reference double, plus 3 ms scheduler jitter).
	// Normalized ratios stay identical, so it must NOT produce a false positive.
	slowHost := base
	slowHost.DNSServerMeanUS *= 2
	slowHost.DNSServerP99MS = 6.2 // 5.0 + (3.5 - 1.0) = 7.5 ms allowed
	slowHost.DNSServerPctLE5MS = 98.5
	slowHost.APIReadP50MS *= 2
	slowHost.APIWriteP50MS *= 2
	slowHost.Probe.RefUnitUS *= 2
	slowHost.Probe.MachineSleepP99MS = 3.5
	slowHost.DNSRatio = slowHost.DNSServerMeanUS / slowHost.Probe.RefUnitUS
	slowHost.APIReadRatio = (slowHost.APIReadP50MS * 1000) / slowHost.Probe.RefUnitUS
	slowHost.APIWriteRatio = (slowHost.APIWriteP50MS * 1000) / slowHost.Probe.RefUnitUS
	if err := evalResult(slowHost, th); err != nil {
		t.Fatalf("2x slower host with matching in-run reference must not false-positive: %v", err)
	}

	// Planted 2x regression in DNS response time (server slows 2x, reference unchanged) MUST fail
	// even though absolute p99 (0.40 ms) is still far below 5 ms!
	dnsReg := base
	dnsReg.DNSServerMeanUS *= 2
	dnsReg.DNSRatio = dnsReg.DNSServerMeanUS / dnsReg.Probe.RefUnitUS
	if err := evalResult(dnsReg, th); err == nil || !strings.Contains(err.Error(), "dns_ratio") {
		t.Fatalf("planted 2x DNS regression must fail naming dns_ratio, got: %v", err)
	}

	// Planted 2x regression in API read time MUST fail.
	readReg := base
	readReg.APIReadP50MS *= 2
	readReg.APIReadRatio = (readReg.APIReadP50MS * 1000) / readReg.Probe.RefUnitUS
	if err := evalResult(readReg, th); err == nil || !strings.Contains(err.Error(), "api_read_ratio") {
		t.Fatalf("planted 2x API read regression must fail naming api_read_ratio, got: %v", err)
	}

	// Planted 2x regression in API write time MUST fail.
	writeReg := base
	writeReg.APIWriteP50MS *= 2
	writeReg.APIWriteRatio = (writeReg.APIWriteP50MS * 1000) / writeReg.Probe.RefUnitUS
	if err := evalResult(writeReg, th); err == nil || !strings.Contains(err.Error(), "api_write_ratio") {
		t.Fatalf("planted 2x API write regression must fail naming api_write_ratio, got: %v", err)
	}

	// Hard SLA failures.
	lowQPS := base
	lowQPS.DNSAchievedQPS = 9500
	if err := evalResult(lowQPS, th); err == nil || !strings.Contains(err.Error(), "throughput") {
		t.Fatalf("low QPS must fail: %v", err)
	}
	highP99 := base
	highP99.DNSServerP99MS = 6.0
	if err := evalResult(highP99, th); err == nil || !strings.Contains(err.Error(), "p99") {
		t.Fatalf("high DNS p99 must fail: %v", err)
	}
	servfail := base
	servfail.DNSServerServfail = 1
	if err := evalResult(servfail, th); err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Fatalf("SERVFAIL must fail: %v", err)
	}
	noVerify := base
	noVerify.APIWriteVerified = 0
	if err := evalResult(noVerify, th); err == nil || !strings.Contains(err.Error(), "verified") {
		t.Fatalf("zero APIWriteVerified with writes must fail: %v", err)
	}
}

func TestVerifyTXTLive(t *testing.T) {
	qname, err := dns.ParseName("w0-s3.z0000.load.example.")
	if err != nil {
		t.Fatal(err)
	}
	wantData, err := dns.ParseData(dns.TypeTXT, `"w=0 seq=3"`, dns.Name{})
	if err != nil {
		t.Fatal(err)
	}
	// Minimal valid-length RRSIG wire payload (18-byte header + root signer + 1-byte sig) for parser check.
	fakeRRSIG := make([]byte, 20)

	startMock := func(txtData []byte, includeRRSIG bool) string {
		t.Helper()
		var lc net.ListenConfig
		pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 512)
			for {
				n, addr, rerr := pc.ReadFrom(buf)
				if rerr != nil {
					return
				}
				var req dns.Message
				if uerr := req.Unpack(buf[:n]); uerr != nil {
					continue
				}
				var out [512]byte
				var b dns.Builder
				b.Reset(out[:], dns.Header{
					ID:            req.Header.ID,
					Response:      true,
					Authoritative: true,
					RCode:         dns.RCodeNoError,
				})
				_ = b.AddQuestion(dns.Question{Name: qname, Type: dns.TypeTXT, Class: dns.ClassIN})
				if txtData != nil {
					_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: qname, Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txtData})
				}
				if includeRRSIG {
					_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: qname, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 60, Data: fakeRRSIG})
				}
				resp, ferr := b.Finish()
				if ferr == nil {
					_, _ = pc.WriteTo(resp, addr)
				}
			}
		}()
		return pc.LocalAddr().String()
	}

	// Exact TXT + RRSIG succeeds.
	okAddr := startMock(wantData, true)
	if !verifyTXTLive(t.Context(), okAddr, "w0-s3.z0000.load.example.", `"w=0 seq=3"`) {
		t.Fatal("verifyTXTLive returned false for matching TXT + RRSIG")
	}

	// Matching NOERROR + RRSIG but stale/different TXT value must fail.
	if verifyTXTLive(t.Context(), okAddr, "w0-s3.z0000.load.example.", `"w=0 seq=99"`) {
		t.Fatal("verifyTXTLive returned true when TXT value did not match")
	}

	// Matching TXT without RRSIG must fail.
	noSigAddr := startMock(wantData, false)
	if verifyTXTLive(t.Context(), noSigAddr, "w0-s3.z0000.load.example.", `"w=0 seq=3"`) {
		t.Fatal("verifyTXTLive returned true when RRSIG was missing")
	}
}

func TestProbeAndCLI(t *testing.T) {
	pFile := filepath.Join(t.TempDir(), "probe.json")
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{"probe", "-duration", "120ms", "-out", pFile}, &out); err != nil {
		t.Fatalf("probe: %v", err)
	}
	got, err := readProbeFile(pFile)
	if err != nil {
		t.Fatalf("readProbeFile: %v", err)
	}
	if got.Samples == 0 || got.RefUnitUS <= 0 {
		t.Fatalf("unexpected probe result: %+v", got)
	}

	out.Reset()
	if err := runMain(t.Context(), []string{"proc-mem", "-label", "unit"}, &out); err != nil {
		t.Fatalf("proc-mem: %v", err)
	}
	if !strings.Contains(out.String(), "VmHWM=") {
		t.Fatalf("unexpected proc-mem output: %q", out.String())
	}

	for _, args := range [][]string{
		{},
		{"unknown"},
		{"seed"},
		{"run", "-with-api=true"},
	} {
		if err := runMain(t.Context(), args, io.Discard); err == nil {
			t.Errorf("runMain(%v) should fail", args)
		}
	}
}

func TestBuildQueryPool(t *testing.T) {
	for _, mode := range []string{modeZones500, modeZone49k} {
		pool, err := buildQueryPool(mode, 10, 0)
		if err != nil {
			t.Fatalf("buildQueryPool(%s): %v", mode, err)
		}
		if len(pool) != 2000 {
			t.Fatalf("pool len = %d, want 2000", len(pool))
		}
		var m dns.Message
		if err := m.Unpack(pool[0].wire); err != nil || !m.HasEDNS || !m.EDNS.DO {
			t.Fatalf("first query in %s invalid: err=%v edns=%v do=%v", mode, err, m.HasEDNS, m.EDNS.DO)
		}
	}
	if _, err := buildQueryPool("invalid", 1, 0); err == nil {
		t.Fatal("invalid mode must fail")
	}
}

func TestSeedAndInProcessBench(t *testing.T) {
	// Seed a tiny signed dataset (2 zones x 5 hosts) and run runBench against an in-process server
	// so seedDatabase, waitServerSigned, runDNSPhase, runAPIReader, runAPIWriter, runConcurrentLogins,
	// and scrapeMetrics are all verified during `make check` without Docker.
	dir := t.TempDir()
	adminPhrase := "unit-bench-phrase-" + strings.Repeat("a", 6)
	loginPhrase := "unit-login-phrase-" + strings.Repeat("b", 6)
	var seedOut bytes.Buffer
	if err := seedDatabase(t.Context(), seedOptions{
		dir:       dir,
		mode:      modeZones500,
		adminPass: adminPhrase,
		loginPass: loginPhrase,
		numZones:  2,
		numHosts:  5,
		logins:    2,
		out:       &seedOut,
	}); err != nil {
		t.Fatalf("seedDatabase zones500: %v", err)
	}
	if !strings.Contains(seedOut.String(), "seeded zones500") {
		t.Fatalf("unexpected seed output: %s", seedOut.String())
	}

	// Also exercise zone49k seeding path at tiny scale.
	if err := seedDatabase(t.Context(), seedOptions{
		dir:       t.TempDir(),
		mode:      modeZone49k,
		adminPass: adminPhrase,
		loginPass: loginPhrase,
		numHosts:  5,
		logins:    1,
		out:       io.Discard,
	}); err != nil {
		t.Fatalf("seedDatabase zone49k: %v", err)
	}

	db, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	logger, err := ulog.New(ulog.Options{Server: "load-unit", Stdout: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Shutdown(context.Background()) }()

	signer := dnsserver.NewSigner(dnsserver.SignerOptions{Store: db, Logger: logger})
	if err := signer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = signer.Shutdown(context.Background()) }()

	var dnsLn *dnsserver.Listener
	for range 10 {
		dnsLn, err = dnsserver.Listen(t.Context(), dnsserver.Options{
			Address: "127.0.0.1:0",
			Handler: dnsserver.NewResponder(db, logger).Respond,
			Logger:  logger,
		})
		if err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dnsLn.Shutdown(context.Background()) }()

	authMgr := auth.New(db, auth.Options{SessionIdle: time.Hour, SessionMax: 24 * time.Hour})
	defer authMgr.Close()

	apiSrv := httptest.NewServer(api.New(api.Options{
		Store:      db,
		Signer:     signer,
		Auth:       authMgr,
		Logger:     logger,
		Server:     "load-unit",
		Started:    time.Now(),
		SessionMax: 24 * time.Hour,
	}))
	defer apiSrv.Close()

	var reg metrics.Registry
	var health metrics.Health
	health.SetReady(true)
	reg.Register(&health, metrics.DNSCollector(dnsLn.Stats), metrics.DNSSECCollector(signer.Stats))
	metricsSrv := httptest.NewServer(metrics.Handler(&reg, &health))
	defer metricsSrv.Close()

	var benchOut bytes.Buffer
	res, err := runBench(t.Context(), benchConfig{
		name:          "unit-mixed",
		mode:          modeZones500,
		profile:       "unit",
		dnsAddr:       dnsLn.Addrs()[0].String(),
		apiURL:        apiSrv.URL,
		metricsURL:    metricsSrv.URL,
		adminPass:     adminPhrase,
		loginPass:     loginPhrase,
		withAPI:       true,
		targetQPS:     200,
		minQPS:        50,
		workers:       4,
		duration:      6 * time.Second,
		warmup:        1 * time.Second,
		expectedZones: 2,
		hostsPerZone:  5,
		loginUsers:    2,
		thresholds: thresholds{
			minQPS:           20,
			maxDNSP99MS:      100,
			maxAPIReadP99MS:  1000,
			maxAPIWriteP99MS: 2000,
		},
		out: &benchOut,
	})
	if err != nil {
		t.Fatalf("runBench: %v\n%s", err, benchOut.String())
	}
	if res.DNSQueries == 0 || res.APIReads == 0 || res.APIWrites == 0 || res.APIWriteVerified == 0 || res.Logins == 0 {
		t.Fatalf("expected non-zero activity in unit bench: %+v", res)
	}
}
