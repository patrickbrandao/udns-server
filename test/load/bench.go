package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func loopbackAddr() netip.Addr {
	return netip.MustParseAddr("127.0.0.1")
}

// benchConfig configures one load scenario run.
type benchConfig struct {
	name          string
	mode          string // zones500 or zone49k
	profile       string // 1g or 256m
	dnsAddr       string
	apiURL        string
	metricsURL    string
	adminPass     string
	loginPass     string
	withAPI       bool
	targetQPS     int
	minQPS        float64
	workers       int
	duration      time.Duration
	warmup        time.Duration
	expectedZones int
	hostsPerZone  int
	loginUsers    int
	probeFile     string
	traceSlow     time.Duration
	thresholds    thresholds
	out           io.Writer
}

type thresholds struct {
	minQPS           float64
	maxDNSP99MS      float64
	maxAPIReadP99MS  float64
	maxAPIWriteP99MS float64
	maxDNSRatio      float64 // server DNS mean_us / ref_unit_us
	maxReadRatio     float64 // API read p50_us / ref_unit_us
	maxWriteRatio    float64 // API write p50_us / ref_unit_us
}

type benchResult struct {
	Scenario          string      `json:"scenario"`
	Mode              string      `json:"mode"`
	Profile           string      `json:"profile"`
	WithAPI           bool        `json:"with_api"`
	SignWaitSec       float64     `json:"sign_wait_s"`
	DurationSec       float64     `json:"duration_s"`
	DNSQueries        int64       `json:"dns_queries"`
	DNSErrors         int64       `json:"dns_errors"`
	DNSMissingRRSIG   int64       `json:"dns_missing_rrsig"`
	DNSAchievedQPS    float64     `json:"dns_achieved_qps"`
	DNSClientP50MS    float64     `json:"dns_client_p50_ms"`
	DNSClientP99MS    float64     `json:"dns_client_p99_ms"`
	DNSServerCount    uint64      `json:"dns_server_count"`
	DNSServerMeanUS   float64     `json:"dns_server_mean_us"`
	DNSServerPctLE5MS float64     `json:"dns_server_pct_le_5ms"`
	DNSServerP99MS    float64     `json:"dns_server_p99_ms"`
	DNSServerServfail uint64      `json:"dns_server_servfail"`
	DNSServerLimited  uint64      `json:"dns_server_limited"`
	APIReads          int64       `json:"api_reads"`
	APIReadErrors     int64       `json:"api_read_errors"`
	APIReadP50MS      float64     `json:"api_read_p50_ms"`
	APIReadP99MS      float64     `json:"api_read_p99_ms"`
	APIWrites         int64       `json:"api_writes"`
	APIWriteErrors    int64       `json:"api_write_errors"`
	APIWriteP50MS     float64     `json:"api_write_p50_ms"`
	APIWriteP99MS     float64     `json:"api_write_p99_ms"`
	APIWriteVerified  int64       `json:"api_write_verified_dns"`
	Logins            int64       `json:"logins"`
	LoginErrors       int64       `json:"login_errors"`
	LoginP50MS        float64     `json:"login_p50_ms"`
	Probe             probeResult `json:"probe"`
	DNSRatio          float64     `json:"dns_ratio"`
	APIReadRatio      float64     `json:"api_read_ratio"`
	APIWriteRatio     float64     `json:"api_write_ratio"`
}

type querySample struct {
	wire      []byte
	wantRCode dns.RCode
	wantRRSIG bool
}

func buildQueryPool(mode string, numZones, numHosts int) ([]querySample, error) {
	if numHosts <= 0 {
		if mode == modeZones500 {
			numHosts = zones500Hosts
		} else {
			numHosts = zone49kHosts
		}
	}
	const poolSize = 2000
	pool := make([]querySample, 0, poolSize)
	for i := range poolSize {
		var qname string
		var qtype dns.Type
		wantRCode := dns.RCodeNoError
		switch mode {
		case modeZones500:
			z := zone500Name(i % numZones)
			switch i % 10 {
			case 7: // NXDOMAIN
				qname = fmt.Sprintf("nx%d.%s", i, z)
				qtype = dns.TypeA
				wantRCode = dns.RCodeNXDomain
			case 8: // NODATA (existing name, no SRV)
				qname = fmt.Sprintf("h%05d.%s", i%numHosts, z)
				qtype = dns.TypeSRV
			case 9: // Apex SOA/NS
				qname = z
				if (i/10)%2 == 0 {
					qtype = dns.TypeSOA
				} else {
					qtype = dns.TypeNS
				}
			default:
				h := (i / 10) % numHosts
				qname = fmt.Sprintf("h%05d.%s", h, z)
				switch h % 4 {
				case 0:
					qtype = dns.TypeA
				case 1:
					qtype = dns.TypeAAAA
				case 2:
					qtype = dns.TypeTXT
				case 3:
					qtype = dns.TypeMX
				}
			}
		case modeZone49k:
			switch i % 10 {
			case 7: // NXDOMAIN
				qname = fmt.Sprintf("nx%d.%s", i, zone49kName)
				qtype = dns.TypeA
				wantRCode = dns.RCodeNXDomain
			case 8: // NODATA
				qname = fmt.Sprintf("h%05d.%s", (i*23)%numHosts, zone49kName)
				qtype = dns.TypeAAAA
			case 9: // Apex SOA
				qname = zone49kName
				qtype = dns.TypeSOA
			default:
				qname = fmt.Sprintf("h%05d.%s", (i*23)%numHosts, zone49kName)
				qtype = dns.TypeA
			}
		default:
			return nil, fmt.Errorf("unknown mode %q", mode)
		}
		wire, err := encodeDNSQuery(uint16(i+1), qname, qtype)
		if err != nil {
			return nil, err
		}
		pool = append(pool, querySample{wire: wire, wantRCode: wantRCode, wantRRSIG: true})
	}
	return pool, nil
}

func encodeDNSQuery(id uint16, qname string, qtype dns.Type) ([]byte, error) {
	name, err := dns.ParseName(qname)
	if err != nil {
		return nil, err
	}
	var buf [512]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: id})
	if err := b.AddQuestion(dns.Question{Name: name, Type: qtype, Class: dns.ClassIN}); err != nil {
		return nil, err
	}
	if err := b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true}); err != nil {
		return nil, err
	}
	msg, err := b.Finish()
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(msg))
	copy(out, msg)
	return out, nil
}

func hasRRSIG(m *dns.Message) bool {
	for _, sec := range []dns.Section{dns.SectionAnswer, dns.SectionAuthority} {
		for rec := range m.Records(sec) {
			if rec.Type == dns.TypeRRSIG {
				return true
			}
		}
	}
	return false
}

func waitServerSigned(ctx context.Context, client *http.Client, metricsURL string, wantZones int) (time.Duration, error) {
	start := time.Now()
	deadline := start.Add(5 * time.Minute)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL+"/readyz", nil)
		if err != nil {
			return 0, err
		}
		resp, err := client.Do(req)
		ready := false
		if err == nil {
			ready = resp.StatusCode == http.StatusOK
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		if ready {
			snap, merr := scrapeMetrics(ctx, client, metricsURL)
			if merr == nil && int(snap.signedZones) >= wantZones && snap.pendingSigs == 0 {
				return time.Since(start), nil
			}
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("server did not finish signing %d zones within 5m", wantZones)
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func runBench(ctx context.Context, cfg benchConfig) (benchResult, error) {
	httpClient := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 64,
			IdleConnTimeout:     30 * time.Second,
		},
	}

	wantZones := cfg.expectedZones
	if wantZones <= 0 {
		if cfg.mode == modeZones500 {
			wantZones = zones500Count
		} else {
			wantZones = 1
		}
	}

	signWait, err := waitServerSigned(ctx, httpClient, cfg.metricsURL, wantZones)
	if err != nil {
		return benchResult{}, err
	}
	_, _ = fmt.Fprintf(cfg.out, "load [%s]: server ready and %d zones signed in %s\n", cfg.name, wantZones, signWait.Round(time.Millisecond))

	pool, err := buildQueryPool(cfg.mode, wantZones, cfg.hostsPerZone)
	if err != nil {
		return benchResult{}, err
	}

	// Prepare API tokens before warmup if API workload is enabled.
	var readerTokens, writerTokens []string
	if cfg.withAPI {
		readerTokens, writerTokens, err = setupAPITokens(ctx, httpClient, cfg.apiURL, cfg.adminPass)
		if err != nil {
			return benchResult{}, fmt.Errorf("setup API tokens: %w", err)
		}
	}

	// Warmup phase (2s default).
	warmupDur := cfg.warmup
	if warmupDur <= 0 {
		warmupDur = 2 * time.Second
	}
	if _, _, _, _, err := runDNSPhase(ctx, cfg.dnsAddr, pool, min(cfg.targetQPS, 4000), max(cfg.workers, 8), warmupDur); err != nil {
		return benchResult{}, fmt.Errorf("warmup DNS: %w", err)
	}

	// Start in-run machine probe if no external probe file was supplied; otherwise the caller
	// runs a concurrent probe container that writes cfg.probeFile.
	var localProbe probeResult
	var probeWG sync.WaitGroup
	var probeCtx context.Context
	var stopProbe context.CancelFunc
	if cfg.probeFile == "" {
		probeCtx, stopProbe = context.WithCancel(ctx)
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			localProbe = runProbe(probeCtx, cfg.duration+2*time.Second)
		}()
	}

	before, err := scrapeMetrics(ctx, httpClient, cfg.metricsURL)
	if err != nil {
		if stopProbe != nil {
			stopProbe()
			probeWG.Wait()
		}
		return benchResult{}, fmt.Errorf("scrape metrics before: %w", err)
	}

	winCtx, cancelWin := context.WithTimeout(ctx, cfg.duration)
	defer cancelWin()

	var (
		apiWG                       sync.WaitGroup
		readLats, writeLats         []time.Duration
		loginLats                   []time.Duration
		readByOp                    = map[string][]time.Duration{}
		writeByOp                   = map[string][]time.Duration{}
		readMu, writeMu, loginMu    sync.Mutex
		readErrs, writeErrs         atomic.Int64
		loginErrs, writeVerifiedDNS atomic.Int64
	)

	t0 := time.Now()
	if cfg.withAPI {
		// 4 concurrent API readers (each <= 10 req/s, well under 20 req/s per-token limit).
		for i, tok := range readerTokens {
			apiWG.Add(1)
			go func(idx int, token string) {
				defer apiWG.Done()
				lats, byOp := runAPIReader(winCtx, httpClient, cfg.apiURL, cfg.mode, wantZones, idx, token, &readErrs, t0, cfg.traceSlow, cfg.out)
				readMu.Lock()
				readLats = append(readLats, lats...)
				for k, v := range byOp {
					readByOp[k] = append(readByOp[k], v...)
				}
				readMu.Unlock()
			}(i, tok)
		}
		// 2 concurrent API writers (disjoint zones/names so zero 412 conflicts).
		for i, tok := range writerTokens {
			apiWG.Add(1)
			go func(idx int, token string) {
				defer apiWG.Done()
				lats, byOp := runAPIWriter(winCtx, httpClient, cfg.apiURL, cfg.dnsAddr, cfg.mode, wantZones, idx, token, &writeErrs, &writeVerifiedDNS, t0, cfg.traceSlow, cfg.out)
				writeMu.Lock()
				writeLats = append(writeLats, lats...)
				for k, v := range byOp {
					writeByOp[k] = append(writeByOp[k], v...)
				}
				writeMu.Unlock()
			}(i, tok)
		}
		// 1 concurrent login worker exercising Argon2id during the measurement window.
		apiWG.Add(1)
		go func() {
			defer apiWG.Done()
			lats := runConcurrentLogins(winCtx, httpClient, cfg.apiURL, cfg.loginPass, cfg.loginUsers, &loginErrs)
			loginMu.Lock()
			loginLats = append(loginLats, lats...)
			loginMu.Unlock()
		}()
	}

	dnsLats, dnsCount, dnsErrs, missingRRSIG, dnsRunErr := runDNSPhase(ctx, cfg.dnsAddr, pool, cfg.targetQPS, cfg.workers, cfg.duration)
	elapsed := time.Since(t0)

	cancelWin()
	apiWG.Wait()

	after, afterErr := scrapeMetrics(ctx, httpClient, cfg.metricsURL)

	var probe probeResult
	if stopProbe != nil {
		stopProbe()
		probeWG.Wait()
		probe = localProbe
	} else {
		// Wait briefly for the companion probe container to finish writing cfg.probeFile.
		deadline := time.Now().Add(30 * time.Second)
		for {
			if p, perr := readProbeFile(cfg.probeFile); perr == nil && p.Samples > 0 {
				probe = p
				break
			}
			if time.Now().After(deadline) {
				return benchResult{}, fmt.Errorf("timed out waiting for probe file %s", cfg.probeFile)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	if dnsRunErr != nil {
		return benchResult{}, dnsRunErr
	}
	if afterErr != nil {
		return benchResult{}, fmt.Errorf("scrape metrics after: %w", afterErr)
	}

	srv := diffDNSStats(before, after)
	res := benchResult{
		Scenario:          cfg.name,
		Mode:              cfg.mode,
		Profile:           cfg.profile,
		WithAPI:           cfg.withAPI,
		SignWaitSec:       signWait.Seconds(),
		DurationSec:       elapsed.Seconds(),
		DNSQueries:        dnsCount,
		DNSErrors:         dnsErrs,
		DNSMissingRRSIG:   missingRRSIG,
		DNSAchievedQPS:    float64(dnsCount) / elapsed.Seconds(),
		DNSClientP50MS:    percentileMS(dnsLats, 50),
		DNSClientP99MS:    percentileMS(dnsLats, 99),
		DNSServerCount:    srv.count,
		DNSServerMeanUS:   srv.meanUS,
		DNSServerPctLE5MS: srv.pctLE5ms,
		DNSServerP99MS:    srv.p99MS,
		DNSServerServfail: srv.servfail,
		DNSServerLimited:  srv.limited,
		APIReads:          int64(len(readLats)),
		APIReadErrors:     readErrs.Load(),
		APIReadP50MS:      percentileMS(readLats, 50),
		APIReadP99MS:      percentileMS(readLats, 99),
		APIWrites:         int64(len(writeLats)),
		APIWriteErrors:    writeErrs.Load(),
		APIWriteP50MS:     percentileMS(writeLats, 50),
		APIWriteP99MS:     percentileMS(writeLats, 99),
		APIWriteVerified:  writeVerifiedDNS.Load(),
		Logins:            int64(len(loginLats)),
		LoginErrors:       loginErrs.Load(),
		LoginP50MS:        percentileMS(loginLats, 50),
		Probe:             probe,
	}
	if probe.RefUnitUS > 0 {
		res.DNSRatio = res.DNSServerMeanUS / probe.RefUnitUS
		if res.APIReads > 0 {
			res.APIReadRatio = (res.APIReadP50MS * 1000) / probe.RefUnitUS
		}
		if res.APIWrites > 0 {
			res.APIWriteRatio = (res.APIWriteP50MS * 1000) / probe.RefUnitUS
		}
	}

	printBenchSummary(cfg.out, res)
	if cfg.withAPI {
		printOpBreakdown(cfg.out, cfg.name, "read", readByOp)
		printOpBreakdown(cfg.out, cfg.name, "write", writeByOp)
	}
	if err := evalResult(res, cfg.thresholds); err != nil {
		return res, err
	}
	return res, nil
}

func runDNSPhase(ctx context.Context, addr string, pool []querySample, targetQPS, workers int, duration time.Duration) (
	lats []time.Duration, total, errs, missingRRSIG int64, err error,
) {
	if workers <= 0 {
		workers = 24
	}
	if targetQPS <= 0 {
		targetQPS = 10_500
	}
	perWorkerQPS := float64(targetQPS) / float64(workers)
	interval := time.Duration(float64(time.Second) / perWorkerQPS)

	workerLats := make([][]time.Duration, workers)
	var totalC, errC, missC atomic.Int64
	var firstErr atomic.Pointer[error]

	var wg sync.WaitGroup
	start := time.Now()
	end := start.Add(duration)

	for w := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var d net.Dialer
			conn, cerr := d.DialContext(ctx, "udp", addr)
			if cerr != nil {
				firstErr.CompareAndSwap(nil, &cerr)
				return
			}
			defer func() { _ = conn.Close() }()

			local := make([]time.Duration, 0, int(perWorkerQPS*duration.Seconds())+64)
			qbuf := make([]byte, 512)
			rbuf := make([]byte, 2048)
			var msg dns.Message
			txID := uint16((id*2000 + 1) & 0xffff)

			// Stagger worker start evenly across one interval to smooth bursts.
			next := start.Add(time.Duration(int64(interval) * int64(id) / int64(workers)))
			seq := id * 79
			for {
				now := time.Now()
				if !now.Before(end) || ctx.Err() != nil {
					break
				}
				if d := next.Sub(now); d > 0 {
					time.Sleep(d)
				}
				next = next.Add(interval)
				if behind := time.Since(next); behind > 10*interval {
					next = time.Now()
				}

				sample := pool[seq%len(pool)]
				seq++
				txID++
				n := copy(qbuf, sample.wire)
				binary.BigEndian.PutUint16(qbuf[:2], txID)

				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				t0 := time.Now()
				if _, werr := conn.Write(qbuf[:n]); werr != nil {
					errC.Add(1)
					continue
				}
				rn, rerr := conn.Read(rbuf)
				dt := time.Since(t0)
				if rerr != nil {
					errC.Add(1)
					continue
				}
				if uerr := msg.Unpack(rbuf[:rn]); uerr != nil ||
					msg.Header.ID != txID ||
					!msg.Header.Response ||
					!msg.Header.Authoritative ||
					msg.Header.RCode != sample.wantRCode {
					errC.Add(1)
					continue
				}
				if sample.wantRRSIG && !hasRRSIG(&msg) {
					missC.Add(1)
					continue
				}
				totalC.Add(1)
				local = append(local, dt)
			}
			workerLats[id] = local
		}(w)
	}
	wg.Wait()

	if p := firstErr.Load(); p != nil {
		return nil, 0, 0, 0, *p
	}
	totalLen := 0
	for _, s := range workerLats {
		totalLen += len(s)
	}
	lats = make([]time.Duration, 0, totalLen)
	for _, s := range workerLats {
		lats = append(lats, s...)
	}
	return lats, totalC.Load(), errC.Load(), missC.Load(), nil
}

func setupAPITokens(ctx context.Context, client *http.Client, apiURL, adminPass string) (readers, writers []string, err error) {
	// Sign in once as admin (over loopback HTTP).
	cookie, err := apiLogin(ctx, client, apiURL, "admin", adminPass)
	if err != nil {
		return nil, nil, fmt.Errorf("admin sign-in: %w", err)
	}
	makeTok := func(name, role string) (string, error) {
		uniqueName := fmt.Sprintf("%s-%d", name, time.Now().UnixNano()%1_000_000)
		body, merr := json.Marshal(map[string]any{
			"name":       uniqueName,
			"role":       role,
			"zones":      nil,
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
		})
		if merr != nil {
			return "", merr
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+"/api/v1/tokens", bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-UDNS-Request", "web")
		req.Header.Set("Cookie", "__Host-udns-session="+cookie)
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusCreated {
			return "", fmt.Errorf("create token %s: status %d body %s", name, resp.StatusCode, raw)
		}
		var out struct {
			Secret string `json:"secret"`
		}
		if err := json.Unmarshal(raw, &out); err != nil || out.Secret == "" {
			return "", fmt.Errorf("parse token %s: %w", name, err)
		}
		return out.Secret, nil
	}

	for i := range 4 {
		tok, err := makeTok(fmt.Sprintf("load-reader-%d", i), "viewer")
		if err != nil {
			return nil, nil, err
		}
		readers = append(readers, tok)
	}
	for i := range 2 {
		tok, err := makeTok(fmt.Sprintf("load-writer-%d", i), "editor")
		if err != nil {
			return nil, nil, err
		}
		writers = append(writers, tok)
	}
	return readers, writers, nil
}

func apiLogin(ctx context.Context, client *http.Client, apiURL, user, pass string) (string, error) {
	body, err := json.Marshal(map[string]any{"username": user, "password": pass})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+"/api/v1/session", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-UDNS-Request", "web")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("login %s: status %d body %s", user, resp.StatusCode, raw)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-udns-session" {
			return c.Value, nil
		}
	}
	return "", fmt.Errorf("login %s: missing session cookie", user)
}

func runAPIReader(ctx context.Context, client *http.Client, apiURL, mode string, numZones, idx int, token string, errs *atomic.Int64, start time.Time, traceSlow time.Duration, out io.Writer) ([]time.Duration, map[string][]time.Duration) {
	var lats []time.Duration
	byOp := map[string][]time.Duration{}
	ticker := time.NewTicker(100 * time.Millisecond) // 10 req/s per reader (4 readers = 40 req/s)
	defer ticker.Stop()
	seq := idx * 17
	for {
		select {
		case <-ctx.Done():
			return lats, byOp
		case <-ticker.C:
		}
		seq++
		zone := strings.TrimSuffix(zone49kName, ".")
		if mode == modeZones500 {
			zone = strings.TrimSuffix(zone500Name(seq%numZones), ".")
		}
		var opName, path string
		switch seq % 6 {
		case 0:
			opName = "zones"
			path = "/api/v1/zones?limit=50"
		case 1:
			opName = "rrsets"
			path = "/api/v1/zones/" + zone + "/rrsets?limit=100"
		case 2:
			opName = "search"
			path = "/api/v1/zones/" + zone + "/rrsets?search=h0001&limit=50"
		case 3:
			opName = "rrset_get"
			path = fmt.Sprintf("/api/v1/zones/%s/rrsets/h00000/A", zone)
		case 4:
			opName = "history"
			path = "/api/v1/zones/" + zone + "/history?limit=20"
		case 5:
			opName = "dnssec"
			path = "/api/v1/zones/" + zone + "/dnssec"
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL+path, nil)
		if err != nil {
			errs.Add(1)
			continue
		}
		req.Header.Set("Authorization", "Bearer "+token)
		t0 := time.Now()
		resp, err := client.Do(req)
		dt := time.Since(t0)
		if err != nil {
			if ctx.Err() != nil {
				return lats, byOp
			}
			errs.Add(1)
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			errs.Add(1)
			continue
		}
		lats = append(lats, dt)
		byOp[opName] = append(byOp[opName], dt)
		if traceSlow > 0 && dt >= traceSlow {
			_, _ = fmt.Fprintf(out, "  slow read  t=+%.2fs op=%s dt=%.1fms\n", time.Since(start).Seconds(), opName, float64(dt)/float64(time.Millisecond))
		}
	}
}

func runAPIWriter(ctx context.Context, client *http.Client, apiURL, dnsAddr, mode string, numZones, idx int, token string, errs, verified *atomic.Int64, start time.Time, traceSlow time.Duration, out io.Writer) ([]time.Duration, map[string][]time.Duration) {
	var lats []time.Duration
	byOp := map[string][]time.Duration{}
	ticker := time.NewTicker(250 * time.Millisecond) // 4 writes/s per writer (2 writers = 8 writes/s)
	defer ticker.Stop()

	versions := map[string]string{}
	seq := 0
	for {
		select {
		case <-ctx.Done():
			return lats, byOp
		case <-ticker.C:
		}
		seq++
		zone := strings.TrimSuffix(zone49kName, ".")
		// Disjoint zones per writer so writers never conflict.
		if mode == modeZones500 {
			span := min(10, max(1, numZones/2))
			zoneIdx := (idx*span + (seq % span)) % max(1, numZones)
			zone = strings.TrimSuffix(zone500Name(zoneIdx), ".")
		}

		var (
			opName       string
			method, path string
			bodyBytes    []byte
			headers      = http.Header{"Authorization": {"Bearer " + token}, "Content-Type": {"application/json"}}
			verifyName   string
			verifyVal    string
			verKey       string
		)

		switch seq % 3 {
		case 0: // Single RRset PUT (create then update).
			opName = "put_rrset"
			recName := fmt.Sprintf("w%d-s%d", idx, seq%5)
			verKey = zone + "/" + recName
			verifyName = recName + "." + zone + "."
			verifyVal = fmt.Sprintf(`"w=%d seq=%d"`, idx, seq)
			method = http.MethodPut
			path = fmt.Sprintf("/api/v1/zones/%s/rrsets/%s/TXT", zone, recName)
			if v := versions[verKey]; v != "" {
				headers.Set("If-Match", fmt.Sprintf("%q", v))
			} else {
				headers.Set("If-None-Match", "*")
			}
			var merr error
			bodyBytes, merr = json.Marshal(map[string]any{"ttl": 60, "records": []string{verifyVal}})
			if merr != nil {
				errs.Add(1)
				continue
			}
		case 1: // Batch of 5 RRsets.
			opName = "batch"
			changes := make([]any, 0, 5)
			for j := range 5 {
				recName := fmt.Sprintf("w%d-b%d-%d", idx, seq, j)
				changes = append(changes, map[string]any{
					"op":      "put",
					"name":    recName,
					"type":    "TXT",
					"ttl":     60,
					"records": []string{fmt.Sprintf(`"batch=%d-%d"`, seq, j)},
					"version": nil,
				})
			}
			method = http.MethodPost
			path = "/api/v1/zones/" + zone + "/batches"
			var merr error
			bodyBytes, merr = json.Marshal(map[string]any{"changes": changes})
			if merr != nil {
				errs.Add(1)
				continue
			}
		case 2: // Dry-run batch of 5 RRsets.
			opName = "batch_dry_run"
			changes := make([]any, 0, 5)
			for j := range 5 {
				changes = append(changes, map[string]any{
					"op":      "put",
					"name":    fmt.Sprintf("w%d-dry-%d-%d", idx, seq, j),
					"type":    "TXT",
					"ttl":     60,
					"records": []string{`"dry-run"`},
					"version": nil,
				})
			}
			method = http.MethodPost
			path = "/api/v1/zones/" + zone + "/batches?dry_run=true"
			var merr error
			bodyBytes, merr = json.Marshal(map[string]any{"changes": changes})
			if merr != nil {
				errs.Add(1)
				continue
			}
		}

		req, err := http.NewRequestWithContext(ctx, method, apiURL+path, bytes.NewReader(bodyBytes))
		if err != nil {
			errs.Add(1)
			continue
		}
		req.Header = headers
		t0 := time.Now()
		resp, err := client.Do(req)
		dt := time.Since(t0)
		if err != nil {
			if ctx.Err() != nil {
				return lats, byOp
			}
			errs.Add(1)
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
			errs.Add(1)
			continue
		}
		if verKey != "" {
			if etag := strings.Trim(resp.Header.Get("ETag"), `"`); etag != "" {
				versions[verKey] = etag
			}
		}
		lats = append(lats, dt)
		byOp[opName] = append(byOp[opName], dt)
		if traceSlow > 0 && dt >= traceSlow {
			_, _ = fmt.Fprintf(out, "  slow write t=+%.2fs op=%s dt=%.1fms\n", time.Since(start).Seconds(), opName, float64(dt)/float64(time.Millisecond))
		}

		// Verify live propagation into DNS answers on PUT edits.
		if verifyName != "" && dnsAddr != "" && verifyTXTLive(ctx, dnsAddr, verifyName, verifyVal) {
			verified.Add(1)
		}
	}
}

func printOpBreakdown(out io.Writer, scenario, kind string, byOp map[string][]time.Duration) {
	if len(byOp) == 0 {
		return
	}
	names := make([]string, 0, len(byOp))
	for k := range byOp {
		names = append(names, k)
	}
	slices.Sort(names)
	var parts []string
	for _, name := range names {
		s := byOp[name]
		parts = append(parts, fmt.Sprintf("%s(n=%d p50=%.1fms p99=%.1fms)", name, len(s), percentileMS(s, 50), percentileMS(s, 99)))
	}
	_, _ = fmt.Fprintf(out, "load [%s]: api_%s breakdown: %s\n", scenario, kind, strings.Join(parts, " "))
}

func verifyTXTLive(ctx context.Context, addr, qname, wantTXT string) bool {
	wantData, err := dns.ParseData(dns.TypeTXT, wantTXT, dns.Name{})
	if err != nil {
		return false
	}
	q, err := encodeDNSQuery(0x4242, qname, dns.TypeTXT)
	if err != nil {
		return false
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(q); err != nil {
		return false
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return false
	}
	var msg dns.Message
	if err := msg.Unpack(buf[:n]); err != nil {
		return false
	}
	if msg.Header.ID != 0x4242 || !msg.Header.Response || !msg.Header.Authoritative || msg.Header.RCode != dns.RCodeNoError || !hasRRSIG(&msg) {
		return false
	}
	for rec := range msg.Records(dns.SectionAnswer) {
		if rec.Type == dns.TypeTXT && bytes.Equal(rec.Data, wantData) {
			return true
		}
	}
	return false
}

func runConcurrentLogins(ctx context.Context, client *http.Client, apiURL, loginPass string, numUsers int, errs *atomic.Int64) []time.Duration {
	if numUsers <= 0 {
		numUsers = loginUserCount
	}
	var lats []time.Duration
	ticker := time.NewTicker(600 * time.Millisecond)
	defer ticker.Stop()
	seq := 0
	for {
		if seq > 0 {
			select {
			case <-ctx.Done():
				return lats
			case <-ticker.C:
			}
		} else if ctx.Err() != nil {
			return lats
		}
		user := fmt.Sprintf("loaduser%d", seq%numUsers)
		seq++
		t0 := time.Now()
		_, err := apiLogin(ctx, client, apiURL, user, loginPass)
		dt := time.Since(t0)
		if err != nil {
			if ctx.Err() != nil {
				return lats
			}
			errs.Add(1)
			continue
		}
		lats = append(lats, dt)
	}
}

func percentileMS(samples []time.Duration, pct int) float64 {
	if len(samples) == 0 {
		return 0
	}
	cp := slices.Clone(samples)
	slices.Sort(cp)
	idx := (len(cp) * pct) / 100
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return float64(cp[idx]) / float64(time.Millisecond)
}

func printBenchSummary(out io.Writer, res benchResult) {
	_, _ = fmt.Fprintf(out,
		"load [%s]: qps=%.0f dns_srv_mean=%.1fµs dns_srv_p99=%.2fms (<=5ms: %.2f%%) dns_cli_p99=%.2fms | ref_unit=%.1fµs machine_p99=%.2fms dns_ratio=%.2f\n",
		res.Scenario, res.DNSAchievedQPS, res.DNSServerMeanUS, res.DNSServerP99MS, res.DNSServerPctLE5MS, res.DNSClientP99MS,
		res.Probe.RefUnitUS, res.Probe.MachineSleepP99MS, res.DNSRatio)
	if res.WithAPI {
		_, _ = fmt.Fprintf(out,
			"load [%s]: api_reads=%d (p50=%.2fms p99=%.2fms ratio=%.2f) api_writes=%d (p50=%.2fms p99=%.2fms ratio=%.2f dns_verified=%d) logins=%d (p50=%.1fms)\n",
			res.Scenario, res.APIReads, res.APIReadP50MS, res.APIReadP99MS, res.APIReadRatio,
			res.APIWrites, res.APIWriteP50MS, res.APIWriteP99MS, res.APIWriteRatio, res.APIWriteVerified,
			res.Logins, res.LoginP50MS)
	}
	if b, err := json.Marshal(res); err == nil {
		_, _ = fmt.Fprintf(out, "load [%s] json: %s\n", res.Scenario, b)
	}
}

// evalResult checks both the absolute SLA targets (specs/000 RNF-02/RNF-03, specs/009 RNF-01)
// and the machine-calibrated ratio limits against the in-run reference so external slowness does
// not cause false positives while a 2x server regression reliably fails.
func evalResult(res benchResult, th thresholds) error {
	var errs []string
	if res.DNSErrors > 0 {
		errs = append(errs, fmt.Sprintf("DNS errors: %d (want 0)", res.DNSErrors))
	}
	if res.DNSMissingRRSIG > 0 {
		errs = append(errs, fmt.Sprintf("DNS answers missing RRSIG: %d (want 0)", res.DNSMissingRRSIG))
	}
	if res.DNSServerServfail > 0 {
		errs = append(errs, fmt.Sprintf("DNS server SERVFAIL answers: %d (want 0)", res.DNSServerServfail))
	}
	if res.DNSServerLimited > 0 {
		errs = append(errs, fmt.Sprintf("DNS rate-limited answers: %d (want 0)", res.DNSServerLimited))
	}
	if th.minQPS > 0 && res.DNSAchievedQPS < th.minQPS {
		errs = append(errs, fmt.Sprintf("DNS throughput %.0f qps < goal %.0f qps", res.DNSAchievedQPS, th.minQPS))
	}

	// Host scheduling jitter adjustment: on a clean/normal host (sleep p99 <= 2 ms) no extra margin
	// is added; if external host load injects scheduling delays > 2 ms, adjust SLA ceilings by the
	// excess jitter so external noise does not cause false positives.
	jitterAllowanceMS := 0.0
	if res.Probe.MachineSleepP99MS > 2.0 {
		jitterAllowanceMS = res.Probe.MachineSleepP99MS - 1.0
	}

	if th.maxDNSP99MS > 0 {
		limit := th.maxDNSP99MS + jitterAllowanceMS
		if res.DNSServerP99MS > limit {
			errs = append(errs, fmt.Sprintf("DNS server processing p99 %.2f ms > %.2f ms (<=5ms: %.2f%%, machine_p99=%.2f ms)",
				res.DNSServerP99MS, limit, res.DNSServerPctLE5MS, res.Probe.MachineSleepP99MS))
		} else if jitterAllowanceMS == 0 && res.DNSServerPctLE5MS < 99.0 {
			errs = append(errs, fmt.Sprintf("DNS server processing <=5ms is %.2f%% < 99.0%%", res.DNSServerPctLE5MS))
		}
	}

	if th.maxDNSRatio > 0 && res.Probe.RefUnitUS > 0 && res.DNSRatio > th.maxDNSRatio {
		errs = append(errs, fmt.Sprintf("DNS response time regressed relative to in-run machine reference: dns_ratio=%.2f > max %.2f (server_mean=%.1fµs, ref_unit=%.1fµs)",
			res.DNSRatio, th.maxDNSRatio, res.DNSServerMeanUS, res.Probe.RefUnitUS))
	}

	if res.WithAPI {
		if res.APIReads == 0 || res.APIReadErrors > 0 {
			errs = append(errs, fmt.Sprintf("API reads: count=%d errors=%d", res.APIReads, res.APIReadErrors))
		}
		if res.APIWrites == 0 || res.APIWriteErrors > 0 {
			errs = append(errs, fmt.Sprintf("API writes: count=%d errors=%d", res.APIWrites, res.APIWriteErrors))
		}
		if res.APIWrites > 0 && res.APIWriteVerified == 0 {
			errs = append(errs, "API writes verified in live DNS: 0 (want > 0)")
		}
		if res.Logins == 0 || res.LoginErrors > 0 {
			errs = append(errs, fmt.Sprintf("concurrent logins: count=%d errors=%d", res.Logins, res.LoginErrors))
		}
		if th.maxAPIReadP99MS > 0 && res.APIReadP99MS > th.maxAPIReadP99MS+jitterAllowanceMS {
			errs = append(errs, fmt.Sprintf("API read p99 %.2f ms > %.2f ms", res.APIReadP99MS, th.maxAPIReadP99MS+jitterAllowanceMS))
		}
		if th.maxAPIWriteP99MS > 0 && res.APIWriteP99MS > th.maxAPIWriteP99MS+jitterAllowanceMS {
			errs = append(errs, fmt.Sprintf("API write p99 %.2f ms > %.2f ms", res.APIWriteP99MS, th.maxAPIWriteP99MS+jitterAllowanceMS))
		}
		if th.maxReadRatio > 0 && res.Probe.RefUnitUS > 0 && res.APIReadRatio > th.maxReadRatio {
			errs = append(errs, fmt.Sprintf("API read time regressed relative to in-run machine reference: api_read_ratio=%.2f > max %.2f (p50=%.2fms, ref_unit=%.1fµs)",
				res.APIReadRatio, th.maxReadRatio, res.APIReadP50MS, res.Probe.RefUnitUS))
		}
		if th.maxWriteRatio > 0 && res.Probe.RefUnitUS > 0 && res.APIWriteRatio > th.maxWriteRatio {
			errs = append(errs, fmt.Sprintf("API write time regressed relative to in-run machine reference: api_write_ratio=%.2f > max %.2f (p50=%.2fms, ref_unit=%.1fµs)",
				res.APIWriteRatio, th.maxWriteRatio, res.APIWriteP50MS, res.Probe.RefUnitUS))
		}
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
