package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

type querySample struct {
	wire      []byte
	wantRCode dns.RCode
	wantRRSIG bool
}

type nodeBenchResult struct {
	Node           string
	DurationSec    float64
	Queries        int64
	Errors         int64
	MissingRRSIG   int64
	AchievedQPS    float64
	ClientP50MS    float64
	ClientP99MS    float64
	ServerCount    uint64
	ServerMeanUS   float64
	ServerPctLE5MS float64
	ServerP99MS    float64
	ServerServfail uint64
	ServerLimited  uint64
}

type scaleClusterSummary struct {
	SimulAggregateQPS float64
	SimulDNSErrors    int64
	SimulMissingRRSIG int64
	SimulServfail     uint64
	MinNodePctLE5MS   float64
	APIReads          int64
	APIReadErrors     int64
	APIReadP50MS      float64
	APIReadP99MS      float64
	APIWrites         int64
	APIWriteErrors    int64
	APIWriteP50MS     float64
	APIWriteP99MS     float64
	PropEdits         int
	PropPerPeerP50MS  float64
	PropPerPeerP95MS  float64
	PropPerPeerP99MS  float64
	PropPerPeerMaxMS  float64
	PropPerPeerLE1S   float64
	PropAllPeersP50MS float64
	PropAllPeersP95MS float64
	PropAllPeersP99MS float64
	PropAllPeersMaxMS float64
	PropAllPeersLE1S  float64
	PropTimeouts      int64
}

type outageMutation struct {
	Zone    string `json:"zone"`
	Name    string `json:"name"`
	Deleted bool   `json:"deleted"`
	Value   string `json:"value,omitempty"`
}

func buildScaleQueryPool(numZones, numHosts int) ([]querySample, error) {
	if numZones <= 0 {
		numZones = mvpDefaultZones
	}
	if numHosts <= 0 {
		numHosts = mvpDefaultHosts
	}
	const poolSize = 2000
	pool := make([]querySample, 0, poolSize)
	for i := range poolSize {
		z := mvpZoneName(i % numZones)
		var qname string
		var qtype dns.Type
		wantRCode := dns.RCodeNoError
		switch i % 10 {
		case 7: // NXDOMAIN
			qname = fmt.Sprintf("nx%d.%s", i, z)
			qtype = dns.TypeA
			wantRCode = dns.RCodeNXDomain
		case 8: // NODATA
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
		wire, err := encodeDNSQuery(uint16(i+1), qname, qtype)
		if err != nil {
			return nil, err
		}
		pool = append(pool, querySample{wire: wire, wantRCode: wantRCode, wantRRSIG: true})
	}
	return pool, nil
}

func runDNSWorkload(ctx context.Context, addr string, pool []querySample, targetQPS, workers int, duration time.Duration) (
	lats []time.Duration, total, errs, missingRRSIG int64, err error,
) {
	if workers <= 0 {
		workers = 24
	}
	if targetQPS <= 0 {
		targetQPS = 10_800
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

			next := start.Add(time.Duration(int64(interval) * int64(id) / int64(workers)))
			seq := id * 79
			for {
				now := time.Now()
				if !now.Before(end) || ctx.Err() != nil {
					break
				}
				if sleep := next.Sub(now); sleep > 0 {
					time.Sleep(sleep)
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

func evalNodeBenchResult(res nodeBenchResult, minQPS, maxDNSP99MS float64) error {
	if maxDNSP99MS <= 0 {
		maxDNSP99MS = 5.0
	}
	var failures []string
	if res.Queries == 0 {
		failures = append(failures, "zero DNS queries completed")
	}
	if res.Errors > 0 {
		failures = append(failures, fmt.Sprintf("dns_errors=%d (want 0)", res.Errors))
	}
	if res.MissingRRSIG > 0 {
		failures = append(failures, fmt.Sprintf("missing_rrsig=%d (want 0)", res.MissingRRSIG))
	}
	if res.ServerServfail > 0 {
		failures = append(failures, fmt.Sprintf("servfail=%d (want 0)", res.ServerServfail))
	}
	if res.ServerLimited > 0 {
		failures = append(failures, fmt.Sprintf("rate_limited=%d (want 0)", res.ServerLimited))
	}
	if res.AchievedQPS < minQPS {
		failures = append(failures, fmt.Sprintf("qps=%.0f < min %.0f", res.AchievedQPS, minQPS))
	}
	if maxDNSP99MS <= 5.0 && res.ServerPctLE5MS < 99.0 {
		failures = append(failures, fmt.Sprintf("server_pct_le_5ms=%.2f%% < 99.0%%", res.ServerPctLE5MS))
	}
	if res.ServerP99MS > maxDNSP99MS {
		failures = append(failures, fmt.Sprintf("server_p99=%.3fms > %.1fms", res.ServerP99MS, maxDNSP99MS))
	}
	if len(failures) > 0 {
		return fmt.Errorf("node %s failed SLA: %s", res.Node, strings.Join(failures, "; "))
	}
	return nil
}

func evalScaleClusterSummary(s scaleClusterSummary, maxDNSP99MS, maxReadP99MS, maxWriteP99MS float64) error {
	if maxDNSP99MS <= 0 {
		maxDNSP99MS = 5.0
	}
	if maxReadP99MS <= 0 {
		maxReadP99MS = 100.0
	}
	if maxWriteP99MS <= 0 {
		maxWriteP99MS = 300.0
	}
	var failures []string
	if s.SimulDNSErrors > 0 {
		failures = append(failures, fmt.Sprintf("simul_dns_errors=%d (want 0)", s.SimulDNSErrors))
	}
	if s.SimulMissingRRSIG > 0 {
		failures = append(failures, fmt.Sprintf("simul_missing_rrsig=%d (want 0)", s.SimulMissingRRSIG))
	}
	if s.SimulServfail > 0 {
		failures = append(failures, fmt.Sprintf("simul_servfail=%d (want 0)", s.SimulServfail))
	}
	if maxDNSP99MS <= 5.0 && s.MinNodePctLE5MS < 99.0 {
		failures = append(failures, fmt.Sprintf("simul_min_pct_le_5ms=%.2f%% < 99.0%%", s.MinNodePctLE5MS))
	}
	if s.APIReads == 0 || s.APIReadErrors > 0 {
		failures = append(failures, fmt.Sprintf("api_reads=%d errors=%d", s.APIReads, s.APIReadErrors))
	}
	if s.APIReadP99MS > maxReadP99MS {
		failures = append(failures, fmt.Sprintf("api_read_p99=%.2fms > %.1fms", s.APIReadP99MS, maxReadP99MS))
	}
	if s.APIWrites == 0 || s.APIWriteErrors > 0 {
		failures = append(failures, fmt.Sprintf("api_writes=%d errors=%d", s.APIWrites, s.APIWriteErrors))
	}
	if s.APIWriteP99MS > maxWriteP99MS {
		failures = append(failures, fmt.Sprintf("api_write_p99=%.2fms > %.1fms", s.APIWriteP99MS, maxWriteP99MS))
	}
	if s.PropEdits == 0 {
		failures = append(failures, "zero propagation edits measured")
	}
	if s.PropTimeouts > 0 {
		failures = append(failures, fmt.Sprintf("prop_timeouts=%d (want 0)", s.PropTimeouts))
	}
	if s.PropAllPeersLE1S < 99.0 {
		failures = append(failures, fmt.Sprintf("prop_all_peers_le_1s=%.2f%% < 99.0%% (p99=%.1fms max=%.1fms)",
			s.PropAllPeersLE1S, s.PropAllPeersP99MS, s.PropAllPeersMaxMS))
	}
	if s.PropPerPeerLE1S < 99.0 {
		failures = append(failures, fmt.Sprintf("prop_per_peer_le_1s=%.2f%% < 99.0%% (p99=%.1fms)",
			s.PropPerPeerLE1S, s.PropPerPeerP99MS))
	}
	if len(failures) > 0 {
		return fmt.Errorf("scale cluster simultaneous/API/propagation SLA failed: %s", strings.Join(failures, "; "))
	}
	return nil
}

func runScaleBench(ctx context.Context, cfg clusterConfig, out io.Writer) error {
	wantZones := cfg.ExpectedZones
	if wantZones <= 0 {
		wantZones = mvpDefaultZones
	}
	hostsPerZone := cfg.HostsPerZone
	if hostsPerZone <= 0 {
		hostsPerZone = mvpDefaultHosts
	}
	perNodeTarget := cfg.PerNodeTarget
	if perNodeTarget <= 0 {
		perNodeTarget = 11_000
	}
	minNodeQPS := cfg.MinNodeQPS
	if minNodeQPS <= 0 {
		minNodeQPS = 10_000
	}
	perNodeDur := time.Duration(cfg.PerNodeSec) * time.Second
	if perNodeDur <= 0 {
		perNodeDur = 8 * time.Second
	}
	simulDur := time.Duration(cfg.SimulSec) * time.Second
	if simulDur <= 0 {
		simulDur = 12 * time.Second
	}
	simulTarget := cfg.SimulTargetQPS
	if simulTarget <= 0 {
		simulTarget = 2500
	}
	workers := cfg.Workers
	if workers <= 0 {
		workers = 24
	}
	propEditsPerNode := cfg.PropEdits
	if propEditsPerNode <= 0 {
		propEditsPerNode = 20 // 5 nodes x 20 = 100 edits -> meaningful p99
	}

	client := newAPIClient(20 * time.Second)
	wantPeers := len(cfg.Nodes) - 1

	// Wait for initial readiness and signing of all 500 zones across all nodes first.
	syncWait, err := waitClusterReadyAndSync(ctx, client, cfg.Nodes, "", wantZones, wantPeers, 6*time.Minute)
	if err != nil {
		return fmt.Errorf("wait initial cluster ready/signed: %w", err)
	}

	cookie, err := client.signIn(ctx, cfg.Nodes[0].HTTPSURL, cfg.AdminUser, cfg.AdminPass)
	if err != nil {
		return fmt.Errorf("admin sign-in on %s: %w", cfg.Nodes[0].Name, err)
	}
	suffix := time.Now().UnixNano() % 1_000_000
	statusTok, err := client.createToken(ctx, cfg.Nodes[0].HTTPSURL, cookie, fmt.Sprintf("mvp-status-%d", suffix), "administrator")
	if err != nil {
		return err
	}
	readerToks := make([]string, len(cfg.Nodes))
	writerToks := make([]string, len(cfg.Nodes))
	for i := range cfg.Nodes {
		readerToks[i], err = client.createToken(ctx, cfg.Nodes[0].HTTPSURL, cookie, fmt.Sprintf("mvp-read-%d-%d", i, suffix), "viewer")
		if err != nil {
			return err
		}
		writerToks[i], err = client.createToken(ctx, cfg.Nodes[0].HTTPSURL, cookie, fmt.Sprintf("mvp-write-%d-%d", i, suffix), "editor")
		if err != nil {
			return err
		}
	}
	if cfg.CanariesOut != "" {
		canaries := map[string]string{
			"scale_session_cookie": cookie,
			"scale_status_token":   statusTok,
		}
		for i := range cfg.Nodes {
			canaries[fmt.Sprintf("scale_reader_token_%d", i)] = readerToks[i]
			canaries[fmt.Sprintf("scale_writer_token_%d", i)] = writerToks[i]
		}
		raw, err := json.Marshal(canaries)
		if err != nil {
			return fmt.Errorf("marshal scale canaries: %w", err)
		}
		if err := os.WriteFile(cfg.CanariesOut, raw, 0o600); err != nil {
			return fmt.Errorf("write scale canaries %s: %w", cfg.CanariesOut, err)
		}
	}

	// Confirm full mesh synchronized state and token propagation on all 5 nodes.
	meshWait, err := waitClusterReadyAndSync(ctx, client, cfg.Nodes, statusTok, wantZones, wantPeers, 2*time.Minute)
	if err != nil {
		return fmt.Errorf("wait full-mesh sync: %w", err)
	}

	// Verify secondary nodes actually synced via snapshot from ns1.
	for i := 1; i < len(cfg.Nodes); i++ {
		snap, err := scrapeMetrics(ctx, client.http, cfg.Nodes[i].MetricsURL)
		if err != nil {
			return fmt.Errorf("scrape snapshot metrics on %s: %w", cfg.Nodes[i].Name, err)
		}
		if snap.snapshotsReceived < 1 {
			return fmt.Errorf("%s: expected udns_sync_snapshots_received_total >= 1, got %d", cfg.Nodes[i].Name, snap.snapshotsReceived)
		}
	}

	_, _ = fmt.Fprintf(out, "mvp [scale]: %d nodes synchronized in full mesh (%d signed zones, %d records/node) ready=%s mesh=%s\n",
		len(cfg.Nodes), wantZones, wantZones*(hostsPerZone+3), syncWait.Round(time.Millisecond), meshWait.Round(time.Millisecond))

	pool, err := buildScaleQueryPool(wantZones, hostsPerZone)
	if err != nil {
		return err
	}

	// Part B: Sequential per-node throughput & server processing latency verification (>= 10k QPS/node).
	for _, n := range cfg.Nodes {
		if _, _, _, _, err := runDNSWorkload(ctx, n.DNSAddr, pool, min(perNodeTarget, 4000), 8, time.Second); err != nil {
			return fmt.Errorf("warmup %s: %w", n.Name, err)
		}
		before, err := scrapeMetrics(ctx, client.http, n.MetricsURL)
		if err != nil {
			return fmt.Errorf("metrics before %s: %w", n.Name, err)
		}
		t0 := time.Now()
		lats, count, errs, miss, runErr := runDNSWorkload(ctx, n.DNSAddr, pool, perNodeTarget, workers, perNodeDur)
		elapsed := time.Since(t0)
		if runErr != nil {
			return fmt.Errorf("dns bench %s: %w", n.Name, runErr)
		}
		after, err := scrapeMetrics(ctx, client.http, n.MetricsURL)
		if err != nil {
			return fmt.Errorf("metrics after %s: %w", n.Name, err)
		}
		srv := diffDNSStats(before, after)
		res := nodeBenchResult{
			Node:           n.Name,
			DurationSec:    elapsed.Seconds(),
			Queries:        count,
			Errors:         errs,
			MissingRRSIG:   miss,
			AchievedQPS:    float64(count) / elapsed.Seconds(),
			ClientP50MS:    percentileMS(lats, 50),
			ClientP99MS:    percentileMS(lats, 99),
			ServerCount:    srv.count,
			ServerMeanUS:   srv.meanUS,
			ServerPctLE5MS: srv.pctLE5ms,
			ServerP99MS:    srv.p99MS,
			ServerServfail: srv.servfail,
			ServerLimited:  srv.limited,
		}
		_, _ = fmt.Fprintf(out, "mvp [scale %s]: qps=%.0f queries=%d errors=%d missing_rrsig=%d servfail=%d server_mean=%.1fus server_p99=%.3fms server_le5ms=%.2f%% client_p50=%.2fms client_p99=%.2fms\n",
			res.Node, res.AchievedQPS, res.Queries, res.Errors, res.MissingRRSIG, res.ServerServfail,
			res.ServerMeanUS, res.ServerP99MS, res.ServerPctLE5MS, res.ClientP50MS, res.ClientP99MS)
		if err := evalNodeBenchResult(res, minNodeQPS, cfg.MaxDNSP99MS); err != nil {
			return err
		}
	}

	// Part C: Simultaneous 5-node DNS load + concurrent API reads, writes and 4-peer propagation SLA.
	beforeAll := make([]metricsSnapshot, len(cfg.Nodes))
	for i, n := range cfg.Nodes {
		snap, err := scrapeMetrics(ctx, client.http, n.MetricsURL)
		if err != nil {
			return fmt.Errorf("simul metrics before %s: %w", n.Name, err)
		}
		beforeAll[i] = snap
	}

	winCtx, cancelWin := context.WithCancel(ctx)
	defer cancelWin()

	var (
		dnsWG                             sync.WaitGroup
		apiWG                             sync.WaitGroup
		simulCount, simulErrs, simulMiss  atomic.Int64
		readErrs, writeErrs, propTimeouts atomic.Int64
		readMu, writeMu, propMu           sync.Mutex
		readLats, writeLats               []time.Duration
		propPerPeerLats, propAllPeersLats []time.Duration
	)

	// Launch simultaneous DNS load across all 5 servers.
	tSimul := time.Now()
	for _, n := range cfg.Nodes {
		dnsWG.Add(1)
		go func(node nodeInfo) {
			defer dnsWG.Done()
			_, c, e, m, rerr := runDNSWorkload(winCtx, node.DNSAddr, pool, simulTarget, 8, simulDur+30*time.Second)
			if rerr != nil && winCtx.Err() == nil {
				simulErrs.Add(1)
			}
			simulCount.Add(c)
			simulErrs.Add(e)
			simulMiss.Add(m)
		}(n)
	}

	// Launch 5 concurrent API readers (one per node, ~8 req/s each = 40 req/s total).
	for i, n := range cfg.Nodes {
		apiWG.Add(1)
		go func(idx int, node nodeInfo, tok string) {
			defer apiWG.Done()
			lats := runScaleAPIReader(winCtx, client, node.HTTPSURL, wantZones, idx, tok, &readErrs)
			readMu.Lock()
			readLats = append(readLats, lats...)
			readMu.Unlock()
		}(i, n, readerToks[i])
	}

	// Launch 5 concurrent API writers (one per node, disjoint zones) measuring write latency + 4-peer propagation.
	var writerWG sync.WaitGroup
	zoneSpan := max(1, wantZones/len(cfg.Nodes))
	for i, n := range cfg.Nodes {
		writerWG.Add(1)
		go func(idx int, src nodeInfo, tok string) {
			defer writerWG.Done()
			peers := make([]nodeInfo, 0, len(cfg.Nodes)-1)
			for j, cand := range cfg.Nodes {
				if j != idx {
					peers = append(peers, cand)
				}
			}
			wLats, perPeer, allPeers := runScaleAPIWriterAndProp(
				ctx, client, src, peers, idx, idx*zoneSpan, zoneSpan, propEditsPerNode, tok, &writeErrs, &propTimeouts,
			)
			writeMu.Lock()
			writeLats = append(writeLats, wLats...)
			writeMu.Unlock()
			propMu.Lock()
			propPerPeerLats = append(propPerPeerLats, perPeer...)
			propAllPeersLats = append(propAllPeersLats, allPeers...)
			propMu.Unlock()
		}(i, n, writerToks[i])
	}

	// Wait until both the minimum simultaneous window and all propagation edits complete.
	writerDone := make(chan struct{})
	go func() {
		writerWG.Wait()
		close(writerDone)
	}()
	select {
	case <-time.After(simulDur):
		<-writerDone
	case <-writerDone:
		if rem := simulDur - time.Since(tSimul); rem > 0 {
			select {
			case <-time.After(rem):
			case <-ctx.Done():
			}
		}
	case <-ctx.Done():
	}

	cancelWin()
	dnsWG.Wait()
	apiWG.Wait()
	simulElapsed := time.Since(tSimul)

	var totalServfail uint64
	minPctLE5 := 100.0
	for i, n := range cfg.Nodes {
		after, err := scrapeMetrics(ctx, client.http, n.MetricsURL)
		if err != nil {
			return fmt.Errorf("simul metrics after %s: %w", n.Name, err)
		}
		srv := diffDNSStats(beforeAll[i], after)
		if srv.count == 0 {
			return fmt.Errorf("simul-5: node %s recorded 0 DNS answers in server metrics", n.Name)
		}
		totalServfail += srv.servfail
		if srv.pctLE5ms < minPctLE5 {
			minPctLE5 = srv.pctLE5ms
		}
	}

	summary := scaleClusterSummary{
		SimulAggregateQPS: float64(simulCount.Load()) / simulElapsed.Seconds(),
		SimulDNSErrors:    simulErrs.Load(),
		SimulMissingRRSIG: simulMiss.Load(),
		SimulServfail:     totalServfail,
		MinNodePctLE5MS:   minPctLE5,
		APIReads:          int64(len(readLats)),
		APIReadErrors:     readErrs.Load(),
		APIReadP50MS:      percentileMS(readLats, 50),
		APIReadP99MS:      percentileMS(readLats, 99),
		APIWrites:         int64(len(writeLats)),
		APIWriteErrors:    writeErrs.Load(),
		APIWriteP50MS:     percentileMS(writeLats, 50),
		APIWriteP99MS:     percentileMS(writeLats, 99),
		PropEdits:         len(propAllPeersLats),
		PropPerPeerP50MS:  percentileMS(propPerPeerLats, 50),
		PropPerPeerP95MS:  percentileMS(propPerPeerLats, 95),
		PropPerPeerP99MS:  percentileMS(propPerPeerLats, 99),
		PropPerPeerMaxMS:  maxMS(propPerPeerLats),
		PropPerPeerLE1S:   pctLE(propPerPeerLats, time.Second),
		PropAllPeersP50MS: percentileMS(propAllPeersLats, 50),
		PropAllPeersP95MS: percentileMS(propAllPeersLats, 95),
		PropAllPeersP99MS: percentileMS(propAllPeersLats, 99),
		PropAllPeersMaxMS: maxMS(propAllPeersLats),
		PropAllPeersLE1S:  pctLE(propAllPeersLats, time.Second),
		PropTimeouts:      propTimeouts.Load(),
	}

	_, _ = fmt.Fprintf(out, "mvp [scale simul-5]: aggregate_qps=%.0f queries=%d errors=%d missing_rrsig=%d servfail=%d min_node_le5ms=%.2f%%\n",
		summary.SimulAggregateQPS, simulCount.Load(), summary.SimulDNSErrors, summary.SimulMissingRRSIG, summary.SimulServfail, summary.MinNodePctLE5MS)
	_, _ = fmt.Fprintf(out, "mvp [scale api]: reads=%d (err=%d p50=%.2fms p99=%.2fms) writes=%d (err=%d p50=%.2fms p99=%.2fms)\n",
		summary.APIReads, summary.APIReadErrors, summary.APIReadP50MS, summary.APIReadP99MS,
		summary.APIWrites, summary.APIWriteErrors, summary.APIWriteP50MS, summary.APIWriteP99MS)
	_, _ = fmt.Fprintf(out, "mvp [scale propagation]: edits=%d timeouts=%d per_peer(p50=%.1fms p95=%.1fms p99=%.1fms max=%.1fms le1s=%.2f%%) all_4_peers(p50=%.1fms p95=%.1fms p99=%.1fms max=%.1fms le1s=%.2f%%)\n",
		summary.PropEdits, summary.PropTimeouts,
		summary.PropPerPeerP50MS, summary.PropPerPeerP95MS, summary.PropPerPeerP99MS, summary.PropPerPeerMaxMS, summary.PropPerPeerLE1S,
		summary.PropAllPeersP50MS, summary.PropAllPeersP95MS, summary.PropAllPeersP99MS, summary.PropAllPeersMaxMS, summary.PropAllPeersLE1S)

	return evalScaleClusterSummary(summary, cfg.MaxDNSP99MS, cfg.MaxAPIReadP99MS, cfg.MaxAPIWriteP99MS)
}

func runScaleAPIReader(ctx context.Context, client *apiClient, baseURL string, numZones, idx int, token string, errs *atomic.Int64) []time.Duration {
	var lats []time.Duration
	ticker := time.NewTicker(125 * time.Millisecond)
	defer ticker.Stop()
	seq := idx * 19
	for {
		select {
		case <-ctx.Done():
			return lats
		case <-ticker.C:
		}
		seq++
		zone := strings.TrimSuffix(mvpZoneName(seq%numZones), ".")
		var path string
		switch seq % 5 {
		case 0:
			path = "/api/v1/zones?limit=50"
		case 1:
			path = "/api/v1/zones/" + zone + "/rrsets?limit=100"
		case 2:
			path = fmt.Sprintf("/api/v1/zones/%s/rrsets/h00000/A", zone)
		case 3:
			path = "/api/v1/zones/" + zone + "/history?limit=10"
		case 4:
			path = "/api/v1/zones/" + zone + "/dnssec"
		}
		t0 := time.Now()
		code, _, _, err := client.doJSON(ctx, http.MethodGet, baseURL+path, "", token, nil, nil)
		dt := time.Since(t0)
		if err != nil {
			if ctx.Err() != nil {
				return lats
			}
			errs.Add(1)
			continue
		}
		if code != http.StatusOK {
			errs.Add(1)
			continue
		}
		lats = append(lats, dt)
	}
}

func runScaleAPIWriterAndProp(
	ctx context.Context,
	client *apiClient,
	src nodeInfo,
	peers []nodeInfo,
	writerIdx, zoneStart, zoneSpan, numEdits int,
	token string,
	writeErrs, propTimeouts *atomic.Int64,
) (writeLats, perPeerLats, allPeersLats []time.Duration) {
	versions := map[string]string{}
	for seq := range numEdits {
		if ctx.Err() != nil {
			break
		}
		zIdx := zoneStart + (seq % max(1, zoneSpan))
		zone := strings.TrimSuffix(mvpZoneName(zIdx), ".")
		recName := fmt.Sprintf("prop-w%d-r%d", writerIdx, seq%5)
		verKey := zone + "/" + recName
		fqdn := recName + "." + zone + "."
		txtVal := fmt.Sprintf(`"mvp-prop w=%d seq=%d"`, writerIdx, seq)

		hdr := map[string]string{}
		if v := versions[verKey]; v != "" {
			hdr["If-Match"] = fmt.Sprintf("%q", v)
		} else {
			hdr["If-None-Match"] = "*"
		}
		url := fmt.Sprintf("%s/api/v1/zones/%s/rrsets/%s/TXT", src.HTTPSURL, zone, recName)
		t0 := time.Now()
		code, _, respHdr, err := client.doJSON(ctx, http.MethodPut, url, "", token, hdr, map[string]any{
			"ttl":     60,
			"records": []string{txtVal},
		})
		dt := time.Since(t0)
		if err != nil || (code != http.StatusOK && code != http.StatusCreated) {
			writeErrs.Add(1)
			continue
		}
		commitAt := time.Now()
		writeLats = append(writeLats, dt)
		if etag := strings.Trim(respHdr.Get("ETag"), `"`); etag != "" {
			versions[verKey] = etag
		}

		// Measure propagation to all other peers over UDP DNS (DO=1 with RRSIG).
		pLats, allDur, ok := waitPeersObserveTXT(ctx, peers, fqdn, txtVal, commitAt, 5*time.Second)
		if !ok {
			propTimeouts.Add(1)
			continue
		}
		perPeerLats = append(perPeerLats, pLats...)
		allPeersLats = append(allPeersLats, allDur)
	}
	return writeLats, perPeerLats, allPeersLats
}

func waitPeersObserveTXT(ctx context.Context, peers []nodeInfo, fqdn, wantTXT string, commitAt time.Time, timeout time.Duration) ([]time.Duration, time.Duration, bool) {
	deadline := commitAt.Add(timeout)
	seen := make([]bool, len(peers))
	perPeer := make([]time.Duration, len(peers))
	remaining := len(peers)

	for remaining > 0 {
		for i, p := range peers {
			if seen[i] {
				continue
			}
			msg, err := queryDNSOnce(ctx, p.DNSAddr, fqdn, dns.TypeTXT, 300*time.Millisecond)
			if err != nil || !msg.Header.Authoritative || msg.Header.RCode != dns.RCodeNoError || !hasRRSIG(&msg) {
				continue
			}
			if slices.Contains(answerTexts(&msg, dns.TypeTXT), wantTXT) {
				seen[i] = true
				perPeer[i] = time.Since(commitAt)
				remaining--
			}
		}
		if remaining == 0 {
			var worst time.Duration
			for _, d := range perPeer {
				if d > worst {
					worst = d
				}
			}
			return perPeer, worst, true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return nil, 0, false
		}
		time.Sleep(15 * time.Millisecond)
	}
	return perPeer, 0, true
}

// runScaleOutage exercises the surviving 4 nodes while one node is killed:
// continuous DNS queries (0 errors) + new creates, updates and deletes via API.
func runScaleOutage(ctx context.Context, cfg clusterConfig, downName, outEditsPath string, out io.Writer) error {
	alive := make([]nodeInfo, 0, len(cfg.Nodes))
	for _, n := range cfg.Nodes {
		if n.Name != downName {
			alive = append(alive, n)
		}
	}
	if len(alive) < 2 {
		return fmt.Errorf("scale-outage: expected at least 2 surviving nodes, got %d", len(alive))
	}
	wantZones := cfg.ExpectedZones
	if wantZones <= 0 {
		wantZones = mvpDefaultZones
	}
	hostsPerZone := cfg.HostsPerZone
	if hostsPerZone <= 0 {
		hostsPerZone = mvpDefaultHosts
	}

	client := newAPIClient(15 * time.Second)
	cookie, err := client.signIn(ctx, alive[0].HTTPSURL, cfg.AdminUser, cfg.AdminPass)
	if err != nil {
		return fmt.Errorf("outage sign-in on %s: %w", alive[0].Name, err)
	}
	tok, err := client.createToken(ctx, alive[0].HTTPSURL, cookie, fmt.Sprintf("mvp-outage-%d", time.Now().UnixNano()%1_000_000), "administrator")
	if err != nil {
		return err
	}
	// Wait briefly for the new token to replicate across the 4 surviving nodes.
	deadline := time.Now().Add(10 * time.Second)
	for {
		okAll := true
		for _, n := range alive {
			if _, serr := client.getStatus(ctx, n.HTTPSURL, tok); serr != nil {
				okAll = false
				break
			}
		}
		if okAll {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("outage token did not propagate across surviving nodes")
		}
		time.Sleep(100 * time.Millisecond)
	}

	pool, err := buildScaleQueryPool(wantZones, hostsPerZone)
	if err != nil {
		return err
	}

	// Start continuous DNS load across all surviving nodes while committing edits.
	dnsCtx, cancelDNS := context.WithCancel(ctx)
	defer cancelDNS()
	var dnsWG sync.WaitGroup
	var dnsTotal, dnsErrs, dnsMiss atomic.Int64
	for _, n := range alive {
		dnsWG.Add(1)
		go func(node nodeInfo) {
			defer dnsWG.Done()
			_, c, e, m, rerr := runDNSWorkload(dnsCtx, node.DNSAddr, pool, 600, 4, 30*time.Second)
			if rerr != nil && dnsCtx.Err() == nil {
				dnsErrs.Add(1)
			}
			dnsTotal.Add(c)
			dnsErrs.Add(e)
			dnsMiss.Add(m)
		}(n)
	}

	var mutations []outageMutation
	// 1. Create 1 new TXT record on each surviving node across distinct zones.
	for i, n := range alive {
		zone := strings.TrimSuffix(mvpZoneName((i*100+11)%wantZones), ".")
		rec := fmt.Sprintf("outage-create-%d", i)
		val := fmt.Sprintf(`"created-during-outage node=%s"`, n.Name)
		u := fmt.Sprintf("%s/api/v1/zones/%s/rrsets/%s/TXT", n.HTTPSURL, zone, rec)
		code, raw, hdr, err := client.doJSON(ctx, http.MethodPut, u, "", tok, map[string]string{"If-None-Match": "*"}, map[string]any{
			"ttl": 60, "records": []string{val},
		})
		if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
			cancelDNS()
			dnsWG.Wait()
			return fmt.Errorf("outage create on %s: status=%d err=%w body=%s", n.Name, code, err, string(raw))
		}
		// Update the first two created records to v2 to also exercise updates during outage.
		if i < 2 {
			etag := strings.Trim(hdr.Get("ETag"), `"`)
			val = fmt.Sprintf(`"updated-during-outage node=%s v=2"`, n.Name)
			code, raw, _, err = client.doJSON(ctx, http.MethodPut, u, "", tok, map[string]string{"If-Match": fmt.Sprintf("%q", etag)}, map[string]any{
				"ttl": 60, "records": []string{val},
			})
			if err != nil || code != http.StatusOK {
				cancelDNS()
				dnsWG.Wait()
				return fmt.Errorf("outage update on %s: status=%d err=%w body=%s", n.Name, code, err, string(raw))
			}
		}
		mutations = append(mutations, outageMutation{Zone: zone, Name: rec, Value: val})
	}

	// 2. Create and delete a record during outage to verify tombstone convergence on restart.
	delZone := strings.TrimSuffix(mvpZoneName(55%wantZones), ".")
	delRec := "outage-deleted"
	delURL := fmt.Sprintf("%s/api/v1/zones/%s/rrsets/%s/TXT", alive[0].HTTPSURL, delZone, delRec)
	code, raw, hdr, err := client.doJSON(ctx, http.MethodPut, delURL, "", tok, map[string]string{"If-None-Match": "*"}, map[string]any{
		"ttl": 60, "records": []string{`"to-be-deleted"`},
	})
	if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
		cancelDNS()
		dnsWG.Wait()
		return fmt.Errorf("outage pre-delete create: status=%d err=%w body=%s", code, err, string(raw))
	}
	etag := strings.Trim(hdr.Get("ETag"), `"`)
	code, raw, _, err = client.doJSON(ctx, http.MethodDelete, delURL, "", tok, map[string]string{"If-Match": fmt.Sprintf("%q", etag)}, nil)
	if err != nil || code != http.StatusNoContent {
		cancelDNS()
		dnsWG.Wait()
		return fmt.Errorf("outage delete: status=%d err=%w body=%s", code, err, string(raw))
	}
	mutations = append(mutations, outageMutation{Zone: delZone, Name: delRec, Deleted: true})

	// Verify all surviving nodes serve the mutations before stopping the DNS workload.
	for _, m := range mutations {
		if m.Deleted {
			continue
		}
		fqdn := m.Name + "." + m.Zone + "."
		if _, _, ok := waitPeersObserveTXT(ctx, alive, fqdn, m.Value, time.Now(), 10*time.Second); !ok {
			cancelDNS()
			dnsWG.Wait()
			return fmt.Errorf("surviving nodes did not converge on %s during outage", fqdn)
		}
	}

	// Let DNS load run at least 2 seconds so outage continuity is thoroughly exercised.
	select {
	case <-time.After(2 * time.Second):
	case <-ctx.Done():
	}
	cancelDNS()
	dnsWG.Wait()

	if dnsTotal.Load() == 0 || dnsErrs.Load() > 0 || dnsMiss.Load() > 0 {
		return fmt.Errorf("outage DNS failed: total=%d errors=%d missing_rrsig=%d", dnsTotal.Load(), dnsErrs.Load(), dnsMiss.Load())
	}

	rawOut, err := json.MarshalIndent(mutations, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(outEditsPath, rawOut, 0o600); err != nil {
		return fmt.Errorf("write edits file %s: %w", outEditsPath, err)
	}
	_, _ = fmt.Fprintf(out, "mvp [scale outage]: %s down; %d surviving nodes served %d DNS queries (errors=0, missing_rrsig=0) and committed %d mutations\n",
		downName, len(alive), dnsTotal.Load(), len(mutations))
	return nil
}

// runScaleConverge waits for all 5 nodes to recover and synchronize after the killed node restarts,
// and proves exact zone count and exact convergence of every outage mutation across all 5 nodes.
func runScaleConverge(ctx context.Context, cfg clusterConfig, editsPath string, out io.Writer) error {
	raw, err := os.ReadFile(editsPath) //nolint:gosec // G304: explicit file path from CLI flag
	if err != nil {
		return fmt.Errorf("read edits %s: %w", editsPath, err)
	}
	var mutations []outageMutation
	if err := json.Unmarshal(raw, &mutations); err != nil {
		return fmt.Errorf("parse edits %s: %w", editsPath, err)
	}
	wantZones := cfg.ExpectedZones
	if wantZones <= 0 {
		wantZones = mvpDefaultZones
	}

	client := newAPIClient(20 * time.Second)
	cookie, err := client.signIn(ctx, cfg.Nodes[0].HTTPSURL, cfg.AdminUser, cfg.AdminPass)
	if err != nil {
		return fmt.Errorf("converge sign-in: %w", err)
	}
	tok, err := client.createToken(ctx, cfg.Nodes[0].HTTPSURL, cookie, fmt.Sprintf("mvp-conv-%d", time.Now().UnixNano()%1_000_000), "administrator")
	if err != nil {
		return err
	}

	wantPeers := len(cfg.Nodes) - 1
	convWait, err := waitClusterReadyAndSync(ctx, client, cfg.Nodes, tok, wantZones, wantPeers, 3*time.Minute)
	if err != nil {
		return fmt.Errorf("wait post-outage convergence: %w", err)
	}

	// Verify exact zone count (500) on every node via API.
	for _, n := range cfg.Nodes {
		count, err := countZonesAPI(ctx, client, n.HTTPSURL, tok)
		if err != nil {
			return fmt.Errorf("count zones on %s: %w", n.Name, err)
		}
		if count != wantZones {
			return fmt.Errorf("%s: zone count = %d, want %d", n.Name, count, wantZones)
		}
	}

	// Verify every mutation via both API and DNS (DO=1 with RRSIG) on all 5 nodes.
	for _, m := range mutations {
		fqdn := m.Name + "." + m.Zone + "."
		for _, n := range cfg.Nodes {
			u := fmt.Sprintf("%s/api/v1/zones/%s/rrsets/%s/TXT", n.HTTPSURL, m.Zone, m.Name)
			code, body, _, err := client.doJSON(ctx, http.MethodGet, u, "", tok, nil, nil)
			if err != nil {
				return fmt.Errorf("API verify %s on %s: %w", fqdn, n.Name, err)
			}
			msg, derr := queryDNSOnce(ctx, n.DNSAddr, fqdn, dns.TypeTXT, 2*time.Second)
			if derr != nil {
				return fmt.Errorf("DNS verify %s on %s: %w", fqdn, n.Name, derr)
			}
			if !msg.Header.Authoritative || !hasRRSIG(&msg) {
				return fmt.Errorf("DNS verify %s on %s: aa=%v rrsig=%v", fqdn, n.Name, msg.Header.Authoritative, hasRRSIG(&msg))
			}
			if m.Deleted {
				if code != http.StatusNotFound {
					return fmt.Errorf("%s: deleted record %s returned API status %d (want 404): %s", n.Name, fqdn, code, string(body))
				}
				if msg.Header.RCode != dns.RCodeNXDomain {
					return fmt.Errorf("%s: deleted record %s returned DNS rcode %v (want NXDOMAIN)", n.Name, fqdn, msg.Header.RCode)
				}
				continue
			}
			if code != http.StatusOK {
				return fmt.Errorf("%s: record %s returned API status %d (want 200): %s", n.Name, fqdn, code, string(body))
			}
			var got struct {
				Records []string `json:"records"`
			}
			if err := json.Unmarshal(body, &got); err != nil {
				return fmt.Errorf("%s: decode %s: %w", n.Name, fqdn, err)
			}
			if !slices.Contains(got.Records, m.Value) {
				return fmt.Errorf("%s: API %s records=%v want %s", n.Name, fqdn, got.Records, m.Value)
			}
			if msg.Header.RCode != dns.RCodeNoError || !slices.Contains(answerTexts(&msg, dns.TypeTXT), m.Value) {
				return fmt.Errorf("%s: DNS %s rcode=%v answers=%v want %s", n.Name, fqdn, msg.Header.RCode, answerTexts(&msg, dns.TypeTXT), m.Value)
			}
		}
	}

	_, _ = fmt.Fprintf(out, "mvp [scale converge]: all %d nodes converged (%d signed zones, %d outage mutations verified via API+DNSSEC) in %s\n",
		len(cfg.Nodes), wantZones, len(mutations), convWait.Round(time.Millisecond))
	return nil
}

func countZonesAPI(ctx context.Context, client *apiClient, baseURL, token string) (int, error) {
	total := 0
	cursor := ""
	for {
		u := baseURL + "/api/v1/zones?limit=500"
		if cursor != "" {
			u += "&cursor=" + cursor
		}
		code, raw, _, err := client.doJSON(ctx, http.MethodGet, u, "", token, nil, nil)
		if err != nil {
			return 0, err
		}
		if code != http.StatusOK {
			return 0, fmt.Errorf("GET %s: status %d: %s", u, code, string(raw))
		}
		var page struct {
			Items      []json.RawMessage `json:"items"`
			NextCursor *string           `json:"next_cursor"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return 0, err
		}
		total += len(page.Items)
		if page.NextCursor == nil || *page.NextCursor == "" {
			return total, nil
		}
		cursor = *page.NextCursor
	}
}
