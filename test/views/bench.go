package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	benchDefaultZones = 40
	benchDefaultHosts = 20
)

func benchZoneName(i int) string {
	return fmt.Sprintf("zv%03d.bench.views.test.", i)
}

// benchViewSpecs defines 5 named views exercising CIDR networks, MMDB countries, and mixed conditions
// across Linux loopback source IPs 127.0.0.1..127.0.0.6 (127.0.0.6 falls back to default).
var benchViewSpecs = []struct {
	name      string
	priority  int
	networks  []string
	countries []string
	sourceIP  string
	wwwOctet  int
}{
	{"bv1-net", 10, []string{"127.0.0.1/32"}, nil, "127.0.0.1", 11},
	{"bv2-br", 20, nil, []string{"BR"}, "127.0.0.2", 12},
	{"bv3-de", 30, nil, []string{"DE"}, "127.0.0.3", 13},
	{"bv4-jp", 40, nil, []string{"JP"}, "127.0.0.4", 14},
	{"bv5-mix", 50, []string{"127.0.0.5/32"}, []string{"FR"}, "127.0.0.5", 15},
}

const benchMMDBSpec = "127.0.0.2/32=BR,127.0.0.3/32=DE,127.0.0.4/32=JP,127.0.0.5/32=FR"

// seedBenchDatabase creates DNSSEC-signed NSEC3 zones each with 5 named views (network + country)
// and writes the matching MMDB database so RNF-01 can be proved in a 1 CPU / 256 MB container.
func seedBenchDatabase(ctx context.Context, dataDir, mmdbPath, adminPass string, numZones, numHosts int, out io.Writer) error {
	start := time.Now()
	if numZones <= 0 {
		numZones = benchDefaultZones
	}
	if numHosts <= 0 {
		numHosts = benchDefaultHosts
	}
	if err := writeMMDBFile(mmdbPath, benchMMDBSpec, 1700001000); err != nil {
		return fmt.Errorf("write bench MMDB: %w", err)
	}

	db, err := store.Open(ctx, dataDir)
	if err != nil {
		return fmt.Errorf("open bench store %s: %w", dataDir, err)
	}
	defer func() { _ = db.Close() }()

	mgr := auth.New(db, auth.Options{SessionIdle: time.Hour, SessionMax: 24 * time.Hour})
	defer mgr.Close()
	boot := config.NewSecret("bench-boot-pass-2026")
	perm := config.NewSecret(adminPass)
	if _, err := mgr.CreateFirstAdministrator(ctx, "admin", boot); err != nil {
		return fmt.Errorf("create bench admin: %w", err)
	}
	sess, err := mgr.Login(ctx, "admin", boot, loopbackAddr())
	if err != nil {
		return err
	}
	if _, err := mgr.ChangePassword(ctx, sess.Value, loopbackAddr(), boot, perm); err != nil {
		return err
	}

	for z := range numZones {
		origin, err := dns.ParseName(benchZoneName(z))
		if err != nil {
			return err
		}
		items, err := buildBenchZoneItems(origin, z, numHosts)
		if err != nil {
			return fmt.Errorf("build bench zone %d: %w", z, err)
		}
		for len(items) > 0 {
			n := min(len(items), store.MaxBatchItems)
			if _, err := db.Commit(ctx, store.Edit{
				Author: "bench-seed",
				Source: store.SourceCLI,
				Items:  items[:n],
			}); err != nil {
				return fmt.Errorf("commit bench zone %d: %w", z, err)
			}
			items = items[n:]
		}
		st, err := db.DNSSEC(store.ZoneKey(origin))
		if err != nil {
			return err
		}
		made, err := dnssec.GenerateKey()
		if err != nil {
			return err
		}
		if _, err := db.ChangeDNSSEC(ctx, store.DNSSECChange{
			Author: "bench-seed",
			Source: store.SourceCLI,
			Zone:   store.ZoneKey(origin),
			Base:   st.Version,
			Action: store.EnableDNSSEC,
			Denial: store.DenialNSEC3,
			NewKey: store.NewDNSSECKey{
				Algorithm: dnssec.Algorithm,
				PublicKey: made.Public().AppendData(nil),
				Private:   made.Secret(),
			},
		}); err != nil {
			return fmt.Errorf("enable DNSSEC bench zone %d: %w", z, err)
		}
	}

	_, _ = fmt.Fprintf(out, "views [bench-seed]: seeded %d signed NSEC3 zones x 5 views (%d trees) in %s\n",
		numZones, numZones*6, time.Since(start).Round(time.Millisecond))
	return nil
}

func buildBenchZoneItems(origin dns.Name, zoneIdx, numHosts int) ([]store.EditItem, error) {
	items := make([]store.EditItem, 0, numHosts+16)
	items = append(items, store.EditItem{
		Key:   store.ZoneKey(origin),
		Value: store.Value{Data: []byte("{}")},
	})
	originText := origin.String()
	soa, err := dns.ParseRRset(origin, dns.TypeSOA, 300, []string{
		"ns1." + originText + " hostmaster." + originText + " 1 3600 600 86400 60",
	}, origin)
	if err != nil {
		return nil, err
	}
	ns, err := dns.ParseRRset(origin, dns.TypeNS, 300, []string{
		"ns1." + originText, "ns2." + originText,
	}, origin)
	if err != nil {
		return nil, err
	}
	items = append(items,
		store.EditItem{Key: store.RRsetKey(origin, origin, dns.TypeSOA), Value: store.Value{RRset: &soa}},
		store.EditItem{Key: store.RRsetKey(origin, origin, dns.TypeNS), Value: store.Value{RRset: &ns}},
	)
	for i := range numHosts {
		owner, err := dns.ParseName(fmt.Sprintf("h%03d.%s", i, originText))
		if err != nil {
			return nil, err
		}
		set, err := dns.ParseRRset(owner, dns.TypeA, 300, []string{fmt.Sprintf("192.0.%d.%d", (zoneIdx%200)+1, (i%200)+1)}, origin)
		if err != nil {
			return nil, err
		}
		items = append(items, store.EditItem{Key: store.RRsetKey(origin, owner, dns.TypeA), Value: store.Value{RRset: &set}})
	}
	wwwName, err := dns.ParseName("www." + originText)
	if err != nil {
		return nil, err
	}
	defWWW, err := dns.ParseRRset(wwwName, dns.TypeA, 300, []string{fmt.Sprintf("192.0.2.%d", (zoneIdx%200)+1)}, origin)
	if err != nil {
		return nil, err
	}
	items = append(items, store.EditItem{Key: store.RRsetKey(origin, wwwName, dns.TypeA), Value: store.Value{RRset: &defWWW}})

	for _, vs := range benchViewSpecs {
		enc, err := store.EncodeViewData(store.ViewData{
			Priority:  vs.priority,
			Networks:  vs.networks,
			Countries: vs.countries,
		})
		if err != nil {
			return nil, err
		}
		ov, err := dns.ParseRRset(wwwName, dns.TypeA, 300, []string{fmt.Sprintf("198.51.%d.%d", vs.wwwOctet, (zoneIdx%200)+1)}, origin)
		if err != nil {
			return nil, err
		}
		items = append(items,
			store.EditItem{Key: store.ZoneViewKey(origin, vs.name), Value: store.Value{Data: enc}},
			store.EditItem{Key: store.RRsetViewKey(origin, vs.name, wwwName, dns.TypeA), Value: store.Value{RRset: &ov}},
		)
	}
	return items, nil
}

type benchOptions struct {
	dnsAddr    string
	metricsURL string
	numZones   int
	targetQPS  int
	minQPS     float64
	workers    int
	warmup     time.Duration
	duration   time.Duration
}

// benchSourceIPs are the 6 Linux loopback source IPs exercised during the RNF-01 benchmark.
// Replaceable in unit tests on platforms where only 127.0.0.1 is bound by default.
var benchSourceIPs = []string{"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5", "127.0.0.6"}

// runViewsBench executes the RNF-01 benchmark (specs/017:16): >= 10,000 QPS (DO=1) across all 5 views + default
// with real MMDB country lookups, checking 0 errors, 0 SERVFAIL, 0 missing RRSIG, and server p99 <= 5 ms.
func runViewsBench(ctx context.Context, opts benchOptions, out io.Writer) error {
	if opts.numZones <= 0 {
		opts.numZones = benchDefaultZones
	}
	if opts.workers <= 0 {
		opts.workers = 24
	}
	if opts.targetQPS <= 0 {
		opts.targetQPS = 11200
	}
	if opts.minQPS <= 0 {
		opts.minQPS = 10000
	}
	if opts.duration <= 0 {
		opts.duration = 8 * time.Second
	}
	if opts.warmup <= 0 {
		opts.warmup = 2 * time.Second
	}

	// Wait for the server to finish signing all 5 views of the last zone.
	lastZone := benchZoneName(opts.numZones - 1)
	if err := waitDNSAnswer(ctx, opts.dnsAddr, "www."+lastZone, dns.TypeA,
		fmt.Sprintf("198.51.11.%d", ((opts.numZones-1)%200)+1), true, 30*time.Second); err != nil {
		return fmt.Errorf("wait bench zones signed: %w", err)
	}

	// Pre-build queries for all zones (www.<zone> A DO=1) and distribute workers across 6 source IPs
	// (127.0.0.1..127.0.0.5 exercise all 5 named views + MMDB; 127.0.0.6 exercises default view).
	queries := make([][]byte, opts.numZones)
	for z := range opts.numZones {
		q, err := buildDNSQuery(uint16(0x5000+z), "www."+benchZoneName(z), dns.TypeA, true)
		if err != nil {
			return err
		}
		queries[z] = q
	}
	sourceIPs := benchSourceIPs
	// Verify every source IP resolves its distinct view before starting the timed window.
	for i, ip := range sourceIPs {
		rep, err := exchangeDNS(ctx, "udp", opts.dnsAddr, ip, queries[0])
		if err != nil {
			return fmt.Errorf("pre-check source %s: %w", ip, err)
		}
		vals, hasSig := extractAnswerValues(&rep, dns.TypeA)
		want := "192.0.2.1"
		if i < len(benchViewSpecs) {
			want = fmt.Sprintf("198.51.%d.1", benchViewSpecs[i].wwwOctet)
		}
		if rep.Header.RCode != dns.RCodeNoError || !hasSig || len(vals) == 0 || vals[0] != want {
			return fmt.Errorf("pre-check source %s: rcode=%s vals=%v hasSig=%v (want %s with RRSIG)",
				ip, rep.Header.RCode, vals, hasSig, want)
		}
	}

	// Warmup window.
	if err := runUDPWindow(ctx, opts.dnsAddr, sourceIPs, queries, opts.workers, opts.targetQPS, opts.warmup, nil); err != nil {
		return fmt.Errorf("warmup: %w", err)
	}

	histBefore, err := fetchDNSHistogram(ctx, opts.metricsURL, "udp")
	if err != nil {
		return fmt.Errorf("metrics before: %w", err)
	}

	var stats benchCounters
	t0 := time.Now()
	if err := runUDPWindow(ctx, opts.dnsAddr, sourceIPs, queries, opts.workers, opts.targetQPS, opts.duration, &stats); err != nil {
		return fmt.Errorf("measured window: %w", err)
	}
	elapsed := time.Since(t0)

	histAfter, err := fetchDNSHistogram(ctx, opts.metricsURL, "udp")
	if err != nil {
		return fmt.Errorf("metrics after: %w", err)
	}

	okCount := stats.ok.Load()
	errCount := stats.errors.Load()
	sfCount := stats.servfail.Load()
	noSigCount := stats.missingSig.Load()
	qps := float64(okCount) / elapsed.Seconds()
	srvTotal, p99UpperMS, under5Ratio := histogramDeltaP99MS(histBefore, histAfter)

	_, _ = fmt.Fprintf(out, "views [RNF-01 bench]: zones=%d views/zone=5 ok=%d qps=%.0f errors=%d servfail=%d missing_rrsig=%d server_samples=%d under_5ms=%.2f%% server_p99_upper=%.2fms\n",
		opts.numZones, okCount, qps, errCount, sfCount, noSigCount, srvTotal, under5Ratio*100, p99UpperMS)

	if errCount > 0 || sfCount > 0 || noSigCount > 0 {
		return fmt.Errorf("bench had errors=%d servfail=%d missing_rrsig=%d", errCount, sfCount, noSigCount)
	}
	if qps < opts.minQPS {
		return fmt.Errorf("QPS %.0f below RNF-01 minimum %.0f", qps, opts.minQPS)
	}
	if srvTotal == 0 {
		return fmt.Errorf("metrics reported 0 UDP samples during bench")
	}
	if under5Ratio < 0.99 || p99UpperMS > 5.0 {
		return fmt.Errorf("server processing latency missed RNF-01: under_5ms=%.2f%% p99_upper=%.2fms (want >=99%% <= 5ms)",
			under5Ratio*100, p99UpperMS)
	}
	return nil
}

type benchCounters struct {
	ok         atomic.Uint64
	errors     atomic.Uint64
	servfail   atomic.Uint64
	missingSig atomic.Uint64
}

func runUDPWindow(ctx context.Context, dnsAddr string, sourceIPs []string, queries [][]byte, workers, targetQPS int, dur time.Duration, counters *benchCounters) error {
	raddr, err := net.ResolveUDPAddr("udp", dnsAddr)
	if err != nil {
		return err
	}
	perWorkerQPS := max(targetQPS/workers, 1)
	interval := time.Second / time.Duration(perWorkerQPS)
	stopAt := time.Now().Add(dur)

	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for w := range workers {
		srcIP := sourceIPs[w%len(sourceIPs)]
		laddr := &net.UDPAddr{IP: net.ParseIP(srcIP)}
		conn, err := net.DialUDP("udp", laddr, raddr)
		if err != nil {
			return fmt.Errorf("dial udp from %s: %w", srcIP, err)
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
				q := queries[idx%len(queries)]
				idx++
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := c.Write(q); err != nil {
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
				_, hasSig := extractAnswerValues(&rep, dns.TypeA)
				if !hasSig {
					counters.missingSig.Add(1)
					continue
				}
				counters.ok.Add(1)
			}
		}(w, conn)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		if e != nil {
			return e
		}
	}
	return nil
}

func fetchDNSHistogram(ctx context.Context, metricsURL, transport string) (promHistogram, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL+"/metrics", nil)
	if err != nil {
		return promHistogram{}, err
	}
	cli := &http.Client{Timeout: 5 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return promHistogram{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return promHistogram{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return promHistogram{}, fmt.Errorf("GET /metrics: HTTP %d", resp.StatusCode)
	}
	return parseDNSHistogram(string(raw), transport)
}
