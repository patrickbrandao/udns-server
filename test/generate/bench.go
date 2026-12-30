package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	v6RevZone = "1.0.0.0.d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa"
	v6FwdZone = "v6.clients.example.com"
)

// ipv6ReverseFQDN returns the canonical nibble-reversed ip6.arpa FQDN for an IPv6 address.
func ipv6ReverseFQDN(addr netip.Addr) string {
	b := addr.As16()
	var sb strings.Builder
	sb.Grow(64 + len("ip6.arpa."))
	const hexChars = "0123456789abcdef"
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hexChars[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hexChars[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa.")
	return sb.String()
}

// ipv6Hex32 returns the 32 lowercase hex digits of an IPv6 address (matching {ip-hex}).
func ipv6Hex32(addr netip.Addr) string {
	b := addr.As16()
	return hex.EncodeToString(b[:])
}

// makeBenchIPv6Address generates deterministic arbitrary addresses spanning 2001:db8:abcd:1::/64.
func makeBenchIPv6Address(idx uint64) netip.Addr {
	var raw [16]byte
	// 2001:0db8:abcd:0001::/64
	raw[0], raw[1] = 0x20, 0x01
	raw[2], raw[3] = 0x0d, 0xb8
	raw[4], raw[5] = 0xab, 0xcd
	raw[6], raw[7] = 0x00, 0x01
	// Spread arbitrary 64-bit host IDs across the /64 space.
	u := (idx+1)*0x9e3779b97f4a7c15 ^ 0xdeadbeefcafe0000
	binary.BigEndian.PutUint64(raw[8:], u)
	return netip.AddrFrom16(raw)
}

type benchV6Options struct {
	dnsAddr    string
	metricsURL string
	signed     bool
	count      int
	workers    int
	targetQPS  int
	minQPS     float64
	warmup     time.Duration
	duration   time.Duration
}

type benchCounters struct {
	ok         atomic.Uint64
	errors     atomic.Uint64
	servfail   atomic.Uint64
	missingSig atomic.Uint64
}

func runBenchV6(ctx context.Context, opts benchV6Options, out io.Writer) error {
	if opts.count <= 0 {
		if opts.signed {
			opts.count = 32
		} else {
			opts.count = 128
		}
	}
	if opts.workers <= 0 {
		opts.workers = 24
	}
	if opts.targetQPS <= 0 {
		opts.targetQPS = 11500
	}
	if opts.minQPS <= 0 {
		opts.minQPS = 10000
	}
	if opts.warmup <= 0 {
		opts.warmup = 2 * time.Second
	}
	if opts.duration <= 0 {
		opts.duration = 6 * time.Second
	}

	type querySpec struct {
		qname    string
		qtype    dns.Type
		wantData string
		wire     []byte
	}
	specs := make([]querySpec, 0, opts.count*2)
	var addrIdx uint64
	for i := range opts.count {
		ip := makeBenchIPv6Address(addrIdx)
		addrIdx++
		ptrQName := ipv6ReverseFQDN(ip)
		fwdHost := fmt.Sprintf("v6-%s.%s.", ipv6Hex32(ip), v6FwdZone)
		wPTR, err := buildDNSQuery(uint16(0x6000+(i*2)), ptrQName, dns.TypePTR, opts.signed)
		if err != nil {
			return err
		}
		wAAAA, err := buildDNSQuery(uint16(0x6001+(i*2)), fwdHost, dns.TypeAAAA, opts.signed)
		if err != nil {
			return err
		}
		specs = append(specs,
			querySpec{qname: ptrQName, qtype: dns.TypePTR, wantData: fwdHost, wire: wPTR},
			querySpec{qname: fwdHost, qtype: dns.TypeAAAA, wantData: ip.String(), wire: wAAAA},
		)
	}

	// Pre-check & warm cache (when signed, this populates every entry in the LRU cache).
	for i, sp := range specs {
		rep, err := exchangeDNS(ctx, "udp", opts.dnsAddr, sp.wire)
		if err != nil {
			return fmt.Errorf("bench-v6 pre-check[%d] %s %s: %w", i, sp.qname, sp.qtype, err)
		}
		if rep.Header.Truncated {
			rep, err = exchangeDNS(ctx, "tcp", opts.dnsAddr, sp.wire)
			if err != nil {
				return fmt.Errorf("bench-v6 pre-check TCP[%d] %s %s: %w", i, sp.qname, sp.qtype, err)
			}
		}
		vals, hasSig := extractAnswerValues(&rep, sp.qtype)
		if rep.Header.RCode != dns.RCodeNoError || len(vals) != 1 || !strings.EqualFold(vals[0], sp.wantData) {
			return fmt.Errorf("bench-v6 pre-check[%d] %s %s: rcode=%s vals=%v (want [%s])",
				i, sp.qname, sp.qtype, rep.Header.RCode, vals, sp.wantData)
		}
		if opts.signed && !hasSig {
			return fmt.Errorf("bench-v6 pre-check[%d] %s %s: missing RRSIG", i, sp.qname, sp.qtype)
		}
	}

	queries := make([][]byte, len(specs))
	qtypes := make([]dns.Type, len(specs))
	for i, sp := range specs {
		queries[i] = sp.wire
		qtypes[i] = sp.qtype
	}

	if err := runUDPBenchWindow(ctx, opts.dnsAddr, queries, qtypes, opts.signed, opts.workers, opts.targetQPS, opts.warmup, nil); err != nil {
		return fmt.Errorf("bench-v6 warmup: %w", err)
	}

	mBefore, err := fetchMetricsText(ctx, opts.metricsURL)
	if err != nil {
		return fmt.Errorf("bench-v6 metrics before: %w", err)
	}
	histBefore, err := parseDNSHistogram(mBefore, "udp")
	if err != nil {
		return err
	}
	hitsBefore := parseMetricCounter(mBefore, "udns_dnssec_dynamic_cache_hits_total")

	var stats benchCounters
	t0 := time.Now()
	if err := runUDPBenchWindow(ctx, opts.dnsAddr, queries, qtypes, opts.signed, opts.workers, opts.targetQPS, opts.duration, &stats); err != nil {
		return fmt.Errorf("bench-v6 measured window: %w", err)
	}
	elapsed := time.Since(t0)

	mAfter, err := fetchMetricsText(ctx, opts.metricsURL)
	if err != nil {
		return fmt.Errorf("bench-v6 metrics after: %w", err)
	}
	histAfter, err := parseDNSHistogram(mAfter, "udp")
	if err != nil {
		return err
	}
	hitsAfter := parseMetricCounter(mAfter, "udns_dnssec_dynamic_cache_hits_total")

	okCount := stats.ok.Load()
	errCount := stats.errors.Load()
	sfCount := stats.servfail.Load()
	noSigCount := stats.missingSig.Load()
	qps := float64(okCount) / elapsed.Seconds()
	srvTotal, p99UpperMS, under5Ratio := histogramDeltaP99MS(histBefore, histAfter)
	cacheHitDelta := hitsAfter - hitsBefore

	modeLabel := "unsigned"
	if opts.signed {
		modeLabel = "dnssec-warm-lru"
	}
	_, _ = fmt.Fprintf(out, "generate [3/6 bench-v6 %s]: ok=%d qps=%.0f errors=%d servfail=%d missing_rrsig=%d server_samples=%d under_5ms=%.2f%% server_p99_upper=%.2fms lru_hits_delta=%.0f\n",
		modeLabel, okCount, qps, errCount, sfCount, noSigCount, srvTotal, under5Ratio*100, p99UpperMS, cacheHitDelta)

	if errCount > 0 || sfCount > 0 || noSigCount > 0 {
		return fmt.Errorf("bench-v6 (%s) had errors=%d servfail=%d missing_rrsig=%d", modeLabel, errCount, sfCount, noSigCount)
	}
	if qps < opts.minQPS {
		return fmt.Errorf("bench-v6 (%s) QPS %.0f below RNF-01 minimum %.0f", modeLabel, qps, opts.minQPS)
	}
	if srvTotal == 0 {
		return fmt.Errorf("bench-v6 (%s) metrics reported 0 UDP samples", modeLabel)
	}
	if under5Ratio < 0.99 || p99UpperMS > 5.0 {
		return fmt.Errorf("bench-v6 (%s) latency missed RNF-01: under_5ms=%.2f%% p99_upper=%.2fms (want >=99%% <= 5ms)",
			modeLabel, under5Ratio*100, p99UpperMS)
	}
	if opts.signed && cacheHitDelta < float64(okCount)/2 {
		return fmt.Errorf("bench-v6 (signed) udns_dnssec_dynamic_cache_hits_total delta=%.0f too low for %d warm queries", cacheHitDelta, okCount)
	}
	return nil
}

func runUDPBenchWindow(ctx context.Context, dnsAddr string, queries [][]byte, qtypes []dns.Type, requireSig bool, workers, targetQPS int, dur time.Duration, counters *benchCounters) error {
	raddr, err := net.ResolveUDPAddr("udp", dnsAddr)
	if err != nil {
		return err
	}
	perWorkerQPS := max(targetQPS/workers, 1)
	interval := time.Second / time.Duration(perWorkerQPS)
	stopAt := time.Now().Add(dur)

	var wg sync.WaitGroup
	for w := range workers {
		conn, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			return fmt.Errorf("dial udp worker %d: %w", w, err)
		}
		wg.Add(1)
		go func(workerID int, c *net.UDPConn) {
			defer wg.Done()
			defer func() { _ = c.Close() }()
			buf := make([]byte, 4096)
			next := time.Now()
			idx := workerID
			for time.Now().Before(stopAt) && ctx.Err() == nil {
				if wait := time.Until(next); wait > 0 {
					time.Sleep(wait)
				}
				next = next.Add(interval)
				slot := idx % len(queries)
				idx++
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := c.Write(queries[slot]); err != nil {
					if counters != nil {
						counters.errors.Add(1)
					}
					continue
				}
				n, err := c.Read(buf)
				if err != nil {
					if counters != nil {
						counters.errors.Add(1)
					}
					continue
				}
				if counters == nil {
					continue
				}
				var rep dns.Message
				if err := rep.Unpack(buf[:n]); err != nil {
					counters.errors.Add(1)
					continue
				}
				if rep.Header.RCode == dns.RCodeServFail {
					counters.servfail.Add(1)
					continue
				}
				if rep.Header.RCode != dns.RCodeNoError {
					counters.errors.Add(1)
					continue
				}
				if requireSig {
					_, hasSig := extractAnswerValues(&rep, qtypes[slot])
					if !hasSig {
						counters.missingSig.Add(1)
						continue
					}
				}
				counters.ok.Add(1)
			}
		}(w, conn)
	}
	wg.Wait()
	return nil
}

// --- Scenario 5: Water Torture Load Test ----------------------------------------------------

type waterTortureOpts struct {
	wtURL       string
	wtDNS       string
	wtMetrics   string
	caPath      string
	bootPass    string
	permPass    string
	logDir      string
	floodTotal  int
	probeTarget int
}

// runWaterTortureScenario floods a DNSSEC-signed $GENERATE zone with random nonexistent subdomains
// while concurrently probing pre-signed and LRU-cached records, proving:
//  1. dnssec.dynamic_sign_rate / dynamic_sign_rate_per_net triggers udns_dnssec_dynamic_limited_total
//     and returns SERVFAIL with EDNS EDE Other (code 0) to the flood;
//  2. Pre-signed static records and LRU-cached synthesized records continue answering NOERROR + RRSIG
//     with zero degradation throughout the attack.
func runWaterTortureScenario(ctx context.Context, opts waterTortureOpts, out io.Writer) error {
	if opts.floodTotal <= 0 {
		opts.floodTotal = 1600
	}
	if opts.probeTarget <= 0 {
		opts.probeTarget = 120
	}
	hc, err := newHTTPClient(opts.caPath, 20*time.Second)
	if err != nil {
		return err
	}
	rest := &restClient{base: opts.wtURL, http: hc}
	cookie, err := rest.signInPermanent(ctx, "admin", opts.bootPass, opts.permPass)
	if err != nil {
		return fmt.Errorf("wt sign-in: %w", err)
	}
	tok, err := rest.createAdminToken(ctx, cookie, "wt-admin")
	if err != nil {
		return fmt.Errorf("wt token: %w", err)
	}

	const wtZone = "torture.example"
	if err := rest.createZone(ctx, tok, wtZone, []string{"wt.generate.test."}); err != nil {
		return err
	}
	if _, err := rest.putRRset(ctx, tok, wtZone, "static", "A", 300, []string{"198.51.100.1"}, false); err != nil {
		return err
	}
	// Regression guard (task 142): boundary RDATA error (octet 2000 > 255) MUST return 422, never 500.
	badCode, badRaw, _, err := rest.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+wtZone+"/generate", "", tok, "", "", map[string]any{
		"directive": "$GENERATE 1-2000 dyn-$ 300 IN A 192.0.2.$",
	})
	if err != nil || badCode != http.StatusUnprocessableEntity {
		return fmt.Errorf("wt invalid boundary $GENERATE: status=%d err=%w body=%s (want 422)", badCode, err, badRaw)
	}
	code, raw, _, err := rest.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+wtZone+"/generate", "", tok, "", "", map[string]any{
		"directive": "$GENERATE 1-254 dyn-$ 300 IN A 192.0.2.$",
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("wt create $GENERATE rule: status=%d err=%w body=%s", code, err, raw)
	}
	if _, err := rest.enableAndActivateDNSSEC(ctx, tok, wtZone, "nsec", 13); err != nil {
		return fmt.Errorf("wt enable DNSSEC: %w", err)
	}

	// Wait for static (pre-signed) and dyn-1 (on-the-fly signed & cached) to both answer with RRSIG.
	if err := waitDNSRecordWithSig(ctx, opts.wtDNS, "static."+wtZone+".", dns.TypeA, "198.51.100.1", 15*time.Second); err != nil {
		return fmt.Errorf("wt wait static signed: %w", err)
	}
	if err := waitDNSRecordWithSig(ctx, opts.wtDNS, "dyn-1."+wtZone+".", dns.TypeA, "192.0.2.1", 15*time.Second); err != nil {
		return fmt.Errorf("wt wait dyn-1 signed: %w", err)
	}
	// Query dyn-1 a second time to verify it is firmly resident in the LRU cache.
	if err := waitDNSRecordWithSig(ctx, opts.wtDNS, "dyn-1."+wtZone+".", dns.TypeA, "192.0.2.1", 5*time.Second); err != nil {
		return fmt.Errorf("wt warm dyn-1 LRU: %w", err)
	}

	mBefore, err := fetchMetricsText(ctx, opts.wtMetrics)
	if err != nil {
		return fmt.Errorf("wt metrics before: %w", err)
	}
	limBefore := parseMetricCounter(mBefore, "udns_dnssec_dynamic_limited_total")
	hitsBefore := parseMetricCounter(mBefore, "udns_dnssec_dynamic_cache_hits_total")
	dynSigsBefore := parseMetricCounter(mBefore, "udns_dnssec_dynamic_signatures_total")

	staticWire, err := buildDNSQuery(0x9001, "static."+wtZone+".", dns.TypeA, true)
	if err != nil {
		return err
	}
	cachedWire, err := buildDNSQuery(0x9002, "dyn-1."+wtZone+".", dns.TypeA, true)
	if err != nil {
		return err
	}

	// Pre-build unique random nonexistent queries for the water-torture flood.
	floodWires := make([][]byte, opts.floodTotal)
	var rnd [8]byte
	for i := range floodWires {
		_, _ = rand.Read(rnd[:])
		qname := fmt.Sprintf("wt-%d-%s.%s.", i, hex.EncodeToString(rnd[:]), wtZone)
		w, err := buildDNSQuery(uint16(0xa000+(i&0x1fff)), qname, dns.TypeA, true)
		if err != nil {
			return err
		}
		floodWires[i] = w
	}

	var (
		floodServFail  atomic.Uint64
		floodEDEOther  atomic.Uint64
		floodNXDomain  atomic.Uint64
		floodOtherErr  atomic.Uint64
		staticOK       atomic.Int64
		staticFail     atomic.Int64
		cachedOK       atomic.Int64
		cachedFail     atomic.Int64
		stopProbes     = make(chan struct{})
		probeWG        sync.WaitGroup
		attackerWG     sync.WaitGroup
		raddr, dialErr = net.ResolveUDPAddr("udp", opts.wtDNS)
	)
	if dialErr != nil {
		return dialErr
	}

	// Launch legitimate probe workers (pre-signed static + LRU-cached dyn-1).
	runProbe := func(wire []byte, wantIP string, okCnt, failCnt *atomic.Int64) {
		defer probeWG.Done()
		conn, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			failCnt.Add(1)
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		for i := 0; i < opts.probeTarget || !isClosed(stopProbes); i++ {
			if ctx.Err() != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Write(wire); err != nil {
				failCnt.Add(1)
				continue
			}
			n, err := conn.Read(buf)
			if err != nil {
				failCnt.Add(1)
				continue
			}
			var rep dns.Message
			if err := rep.Unpack(buf[:n]); err != nil {
				failCnt.Add(1)
				continue
			}
			vals, hasSig := extractAnswerValues(&rep, dns.TypeA)
			if rep.Header.RCode != dns.RCodeNoError || !hasSig || len(vals) != 1 || vals[0] != wantIP {
				failCnt.Add(1)
				continue
			}
			okCnt.Add(1)
			if isClosed(stopProbes) && i+1 >= opts.probeTarget {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	probeWG.Add(2)
	go runProbe(staticWire, "198.51.100.1", &staticOK, &staticFail)
	go runProbe(cachedWire, "192.0.2.1", &cachedOK, &cachedFail)

	// Launch water-torture attacker flood across 16 concurrent UDP workers.
	const attackWorkers = 16
	perWorker := max(len(floodWires)/attackWorkers, 1)
	for w := range attackWorkers {
		start := w * perWorker
		end := min(start+perWorker, len(floodWires))
		if w == attackWorkers-1 {
			end = len(floodWires)
		}
		if start >= end {
			continue
		}
		attackerWG.Add(1)
		go func(slice [][]byte) {
			defer attackerWG.Done()
			conn, err := net.DialUDP("udp", nil, raddr)
			if err != nil {
				floodOtherErr.Add(uint64(len(slice)))
				return
			}
			defer func() { _ = conn.Close() }()
			buf := make([]byte, 4096)
			for _, q := range slice {
				if ctx.Err() != nil {
					return
				}
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := conn.Write(q); err != nil {
					floodOtherErr.Add(1)
					continue
				}
				n, err := conn.Read(buf)
				if err != nil {
					floodOtherErr.Add(1)
					continue
				}
				var rep dns.Message
				if err := rep.Unpack(buf[:n]); err != nil {
					floodOtherErr.Add(1)
					continue
				}
				switch rep.Header.RCode {
				case dns.RCodeServFail:
					floodServFail.Add(1)
					if hasEDE(&rep, dns.EDEOther) {
						floodEDEOther.Add(1)
					}
				case dns.RCodeNXDomain:
					floodNXDomain.Add(1)
				default:
					floodOtherErr.Add(1)
				}
			}
		}(floodWires[start:end])
	}
	attackerWG.Wait()
	close(stopProbes)
	probeWG.Wait()

	mAfter, err := fetchMetricsText(ctx, opts.wtMetrics)
	if err != nil {
		return fmt.Errorf("wt metrics after: %w", err)
	}
	limAfter := parseMetricCounter(mAfter, "udns_dnssec_dynamic_limited_total")
	hitsAfter := parseMetricCounter(mAfter, "udns_dnssec_dynamic_cache_hits_total")
	dynSigsAfter := parseMetricCounter(mAfter, "udns_dnssec_dynamic_signatures_total")
	limDelta := limAfter - limBefore
	hitsDelta := hitsAfter - hitsBefore

	if opts.logDir != "" {
		if err := exportAuditAndAccessLogs(ctx, rest, tok, "wt", opts.logDir); err != nil {
			return err
		}
	}

	_, _ = fmt.Fprintf(out, "generate [5/6 water-torture]: flood=%d (servfail=%d ede_other=%d nxdomain=%d err=%d) | limited_metric=%.0f->%.0f (+%.0f) dyn_sigs=%.0f->%.0f | static_presigned=%d/%d ok | cached_lru=%d/%d ok (lru_hits=+%.0f)\n",
		len(floodWires), floodServFail.Load(), floodEDEOther.Load(), floodNXDomain.Load(), floodOtherErr.Load(),
		limBefore, limAfter, limDelta, dynSigsBefore, dynSigsAfter,
		staticOK.Load(), staticOK.Load()+staticFail.Load(),
		cachedOK.Load(), cachedOK.Load()+cachedFail.Load(), hitsDelta)

	if floodServFail.Load() == 0 || floodEDEOther.Load() == 0 {
		return fmt.Errorf("water-torture did not trigger SERVFAIL+EDEOther: servfail=%d ede_other=%d", floodServFail.Load(), floodEDEOther.Load())
	}
	if floodEDEOther.Load() != floodServFail.Load() {
		return fmt.Errorf("some rate-limited SERVFAIL replies missed EDE Other: servfail=%d ede_other=%d", floodServFail.Load(), floodEDEOther.Load())
	}
	if limDelta < 100 {
		return fmt.Errorf("udns_dnssec_dynamic_limited_total delta=%.0f too low (want >= 100)", limDelta)
	}
	if staticFail.Load() > 0 || staticOK.Load() < int64(opts.probeTarget) {
		return fmt.Errorf("pre-signed static answers degraded during water-torture: ok=%d fail=%d", staticOK.Load(), staticFail.Load())
	}
	if cachedFail.Load() > 0 || cachedOK.Load() < int64(opts.probeTarget) {
		return fmt.Errorf("LRU-cached dynamic answers degraded during water-torture: ok=%d fail=%d", cachedOK.Load(), cachedFail.Load())
	}
	if hitsDelta < float64(opts.probeTarget) {
		return fmt.Errorf("udns_dnssec_dynamic_cache_hits_total delta=%.0f < %d during water-torture", hitsDelta, opts.probeTarget)
	}
	return nil
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func waitDNSRecordWithSig(ctx context.Context, addr, qname string, qtype dns.Type, wantVal string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		rep, err := queryDNS(ctx, addr, qname, qtype, true)
		if err == nil {
			vals, hasSig := extractAnswerValues(&rep, qtype)
			if rep.Header.RCode == dns.RCodeNoError && hasSig && len(vals) > 0 && strings.EqualFold(vals[0], wantVal) {
				return nil
			}
			last = fmt.Sprintf("rcode=%s hasSig=%v vals=%v", rep.Header.RCode, hasSig, vals)
		} else {
			last = err.Error()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errors.New("timed out waiting for signed " + qname + ": " + last)
}
