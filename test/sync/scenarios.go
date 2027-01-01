package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
	usync "github.com/patrickbrandao/udns-server/internal/sync"
)

type runConfig struct {
	Nodes       []nodeConfig `json:"nodes"`
	RotNodes    []nodeConfig `json:"rot_nodes"`
	NS6         nodeConfig   `json:"ns6"`
	ProxyCtrl   string       `json:"proxy_ctrl"`
	AdminUser   string       `json:"admin_user"`
	AdminPass   string       `json:"admin_pass"`
	GroupSecret string       `json:"group_secret"`
	RotSecret1  string       `json:"rot_secret_1"`
	RotSecret2  string       `json:"rot_secret_2"`
	Network     string       `json:"network"`
	Image       string       `json:"image"`
	CertDir     string       `json:"cert_dir"`
	NS6Volume   string       `json:"ns6_volume"`
}

type runner struct {
	cfg   runConfig
	api   *apiClient
	proxy *proxyController
	out   io.Writer

	nodes       []nodeConfig
	dockerFn    func(ctx context.Context, args ...string) (string, error)
	propRounds  int
	slowBatches int
	rotDelay    time.Duration
}

func newRunner(cfg runConfig, out io.Writer) *runner {
	return &runner{
		cfg:         cfg,
		api:         newAPIClient(),
		proxy:       newProxyController(cfg.ProxyCtrl),
		out:         out,
		nodes:       slices.Clone(cfg.Nodes),
		dockerFn:    dockerOutput,
		propRounds:  40,
		slowBatches: 360,
		rotDelay:    400 * time.Millisecond,
	}
}

func (r *runner) dockerExec(ctx context.Context, args ...string) error {
	_, err := r.dockerFn(ctx, args...)
	return err
}

func (r *runner) dockerOut(ctx context.Context, args ...string) (string, error) {
	return r.dockerFn(ctx, args...)
}

func (r *runner) logf(format string, args ...any) {
	_, _ = fmt.Fprintf(r.out, format+"\n", args...)
}

func (r *runner) runAll(ctx context.Context) error {
	// Wait for initial 5-node mesh to synchronize.
	cookie, err := r.api.signIn(ctx, r.nodes[0].HTTPSURL, r.cfg.AdminUser, r.cfg.AdminPass)
	if err != nil {
		return fmt.Errorf("initial login: %w", err)
	}
	adminTok, err := r.api.createAdminToken(ctx, r.nodes[0].HTTPSURL, cookie, "sync-e2e-main")
	if err != nil {
		return fmt.Errorf("create main token: %w", err)
	}
	if err := r.waitAllSynchronized(ctx, r.nodes, adminTok, len(r.nodes)-1, 30*time.Second); err != nil {
		return fmt.Errorf("initial 5-node mesh did not synchronize: %w", err)
	}
	r.logf("sync: 5-node mesh ready and synchronized")

	// 1. Propagation SLA (specs/008 RNF-01, D-0005): 5 nodes, 100 ms simulated latency, 99% <= 1 s.
	if err := r.runPropagationScenario(ctx, cookie, adminTok); err != nil {
		return fmt.Errorf("scenario [propagation]: %w", err)
	}

	// 2. Chaos & convergence + full snapshot recovery (specs/008:150).
	removedServerID, err := r.runChaosAndSnapshotScenario(ctx, adminTok)
	if err != nil {
		return fmt.Errorf("scenario [chaos]: %w", err)
	}

	// 3. Slow/stalled peer isolation (specs/008:151).
	// Re-authenticate on ns1 because sessions are in-memory and ns1 was SIGKILLed during chaos.
	freshCookie, err := r.api.signIn(ctx, r.nodes[0].HTTPSURL, r.cfg.AdminUser, r.cfg.AdminPass+"-perm")
	if err != nil {
		return fmt.Errorf("re-login after chaos SIGKILL: %w", err)
	}
	if err := r.runSlowPeerScenario(ctx, freshCookie, adminTok); err != nil {
		return fmt.Errorf("scenario [slow-peer]: %w", err)
	}

	// 4. Zero-downtime secret rotation on 3 real servers via SIGHUP (specs/008:153).
	if err := r.runSecretRotationScenario(ctx); err != nil {
		return fmt.Errorf("scenario [secret-rotation]: %w", err)
	}

	// 5. Protocol version compatibility (specs/008:154).
	if err := r.runVersionCompatScenario(ctx, adminTok); err != nil {
		return fmt.Errorf("scenario [version-compat]: %w", err)
	}

	// 6. Channel security proof & D-0012 trigger evaluation (specs/008:152, D-0012).
	if err := r.runSecurityD0012Scenario(ctx, adminTok, removedServerID); err != nil {
		return fmt.Errorf("scenario [security-d0012]: %w", err)
	}

	return nil
}

func (r *runner) waitAllSynchronized(ctx context.Context, nodes []nodeConfig, token string, wantPeers int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr string
	for time.Now().Before(deadline) {
		allOK := true
		for _, n := range nodes {
			st, err := r.api.getStatus(ctx, n.HTTPSURL, token)
			if err != nil {
				allOK = false
				lastErr = fmt.Sprintf("%s: %v", n.Name, err)
				break
			}
			if st.State != "synchronized" || st.PeersConnected < wantPeers || st.PendingBatches != 0 {
				allOK = false
				lastErr = fmt.Sprintf("%s: state=%s connected=%d/%d pending=%d",
					n.Name, st.State, st.PeersConnected, st.PeersTotal, st.PendingBatches)
				break
			}
		}
		if allOK {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("timed out waiting for %d nodes synchronized (%s)", len(nodes), lastErr)
}

func (r *runner) waitDNSRecordOnAll(ctx context.Context, nodes []nodeConfig, qname, wantTXT string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		allOK := true
		for _, n := range nodes {
			rc, vals, _, err := queryTXTValues(ctx, n.DNSAddr, qname)
			if err != nil || rc != dns.RCodeNoError || !slices.Contains(vals, wantTXT) {
				allOK = false
				break
			}
		}
		if allOK {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	return fmt.Errorf("DNS TXT %s = %s did not appear on all %d nodes within %s", qname, wantTXT, len(nodes), timeout)
}

// Scenario 1: Propagation SLA with 5 servers and 100 ms simulated one-way latency (specs/008 RNF-01, D-0005).
func (r *runner) runPropagationScenario(ctx context.Context, cookie, adminTok string) error {
	r.logf("sync [1/6 propagation]: configuring 100ms one-way latency (200ms RTT) across 5 servers")
	const zone = "prop.sync.test"
	if err := r.api.createZone(ctx, r.nodes[0].HTTPSURL, adminTok, zone); err != nil {
		return err
	}
	if _, err := r.api.putRRset(ctx, r.nodes[0].HTTPSURL, adminTok, zone, "seed", "TXT", 60, []string{`"ready"`}, "*"); err != nil {
		return err
	}
	if err := r.waitDNSRecordOnAll(ctx, r.nodes, "seed."+zone+".", `"ready"`, 10*time.Second); err != nil {
		return err
	}

	// Create 1 dedicated token per node so writes stay far below the 20 req/s per-credential rate limit.
	nodeTokens := make([]string, len(r.nodes))
	for i := range r.nodes {
		tok, err := r.api.createAdminToken(ctx, r.nodes[0].HTTPSURL, cookie, fmt.Sprintf("prop-node-%d", i+1))
		if err != nil {
			return err
		}
		nodeTokens[i] = tok
	}
	if err := r.waitAllSynchronized(ctx, r.nodes, adminTok, len(r.nodes)-1, 10*time.Second); err != nil {
		return err
	}

	// Enable 100 ms one-way simulated latency on the chaos proxy.
	if err := r.proxy.setLatency(ctx, 100); err != nil {
		return err
	}
	defer func() {
		_ = r.proxy.setLatency(context.WithoutCancel(ctx), 0)
	}()

	rounds := r.propRounds
	if rounds <= 0 {
		rounds = 40
	}
	var (
		mu             sync.Mutex
		allPeerSamples = make([]time.Duration, 0, rounds*len(r.nodes))
		perPeerSamples = make([]time.Duration, 0, rounds*len(r.nodes)*(len(r.nodes)-1))
	)

	for round := range rounds {
		var wg sync.WaitGroup
		errCh := make(chan error, len(r.nodes))

		for srcIdx := range r.nodes {
			wg.Add(1)
			go func(idx, rnd int) {
				defer wg.Done()
				src := r.nodes[idx]
				rel := fmt.Sprintf("r-%d-%d", idx, rnd)
				fqdn := rel + "." + zone + "."
				val := fmt.Sprintf(`"prop-%d-%d"`, idx, rnd)

				if _, err := r.api.putRRset(ctx, src.HTTPSURL, nodeTokens[idx], zone, rel, "TXT", 60, []string{val}, "*"); err != nil {
					errCh <- fmt.Errorf("write on %s: %w", src.Name, err)
					return
				}
				t0 := time.Now()

				// Poll every other server over UDP DNS until all 4 serve the new value.
				seen := make([]time.Duration, len(r.nodes))
				remaining := len(r.nodes) - 1
				deadline := t0.Add(5 * time.Second)

				for remaining > 0 && time.Now().Before(deadline) {
					for dstIdx := range r.nodes {
						if dstIdx == idx || seen[dstIdx] > 0 {
							continue
						}
						rc, vals, _, err := queryTXTValues(ctx, r.nodes[dstIdx].DNSAddr, fqdn)
						if err == nil && rc == dns.RCodeNoError && slices.Contains(vals, val) {
							seen[dstIdx] = time.Since(t0)
							remaining--
						}
					}
					if remaining > 0 {
						select {
						case <-ctx.Done():
							errCh <- ctx.Err()
							return
						case <-time.After(15 * time.Millisecond):
						}
					}
				}
				if remaining > 0 {
					var diag []string
					for _, n := range r.nodes {
						if st, sErr := r.api.getStatus(ctx, n.HTTPSURL, adminTok); sErr == nil {
							diag = append(diag, fmt.Sprintf("%s=%s(%d/%d,pend=%d)", n.Name, st.State, st.PeersConnected, st.PeersTotal, st.PendingBatches))
						}
					}
					errCh <- fmt.Errorf("%s edit %s did not propagate to %d peers within 5s (status: %s)",
						src.Name, fqdn, remaining, strings.Join(diag, " "))
					return
				}

				var worst time.Duration
				mu.Lock()
				for dstIdx := range r.nodes {
					if dstIdx == idx {
						continue
					}
					perPeerSamples = append(perPeerSamples, seen[dstIdx])
					if seen[dstIdx] > worst {
						worst = seen[dstIdx]
					}
				}
				allPeerSamples = append(allPeerSamples, worst)
				mu.Unlock()
			}(srcIdx, round)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			return err
		}
	}

	allSum := summarizeLatencies(allPeerSamples, time.Second)
	perSum := summarizeLatencies(perPeerSamples, time.Second)
	r.logf("sync [1/6 propagation]: all-4-peers (n=%d): p50=%s p95=%s p99=%s max=%s <=1s=%.2f%%",
		allSum.Count, allSum.P50.Round(time.Millisecond), allSum.P95.Round(time.Millisecond),
		allSum.P99.Round(time.Millisecond), allSum.Max.Round(time.Millisecond), allSum.PctLE)
	r.logf("sync [1/6 propagation]: per-peer    (n=%d): p50=%s p95=%s p99=%s max=%s <=1s=%.2f%%",
		perSum.Count, perSum.P50.Round(time.Millisecond), perSum.P95.Round(time.Millisecond),
		perSum.P99.Round(time.Millisecond), perSum.Max.Round(time.Millisecond), perSum.PctLE)

	if allSum.PctLE < 99.0 || allSum.P99 > time.Second {
		return fmt.Errorf("propagation SLA failed: all-peers p99=%s, <=1s=%.2f%% (want >= 99%% <= 1s)", allSum.P99, allSum.PctLE)
	}
	if err := r.proxy.setLatency(ctx, 0); err != nil {
		return err
	}
	return r.waitAllSynchronized(ctx, r.nodes, adminTok, len(r.nodes)-1, 15*time.Second)
}

// Scenario 2: Network partitions, random SIGKILL crashes/restarts, full snapshot recovery, exact convergence.
func (r *runner) runChaosAndSnapshotScenario(ctx context.Context, adminTok string) (string, error) {
	r.logf("sync [2/6 chaos]: testing partitions, random SIGKILL + restarts, DNSSEC, conflicts, and snapshot recovery")
	const zone = "chaos.sync.test"
	if err := r.api.createZone(ctx, r.nodes[0].HTTPSURL, adminTok, zone); err != nil {
		return "", err
	}
	if _, err := r.api.enableDNSSEC(ctx, r.nodes[0].HTTPSURL, adminTok, zone); err != nil {
		return "", err
	}
	if _, err := r.api.putRRset(ctx, r.nodes[0].HTTPSURL, adminTok, zone, "base", "A", 300, []string{"192.0.2.10"}, "*"); err != nil {
		return "", err
	}
	if err := r.waitAllSynchronized(ctx, r.nodes, adminTok, len(r.nodes)-1, 20*time.Second); err != nil {
		return "", err
	}

	// Wait until all 5 nodes serve RRSIG for base.chaos.sync.test.
	if err := r.waitDNSSECSigned(ctx, r.nodes, "base."+zone+".", 20*time.Second); err != nil {
		return "", err
	}

	// Partition into {ns1, ns2} vs {ns3, ns4, ns5}.
	if err := r.proxy.setPartition(ctx, [][]string{
		{"ns1", "ns2"},
		{"ns3", "ns4", "ns5"},
	}); err != nil {
		return "", err
	}
	r.logf("sync [2/6 chaos]: partition active {ns1,ns2} | {ns3,ns4,ns5}")

	// Verify nodes detect partial connectivity and still accept writes locally.
	if err := r.waitPartialState(ctx, r.nodes[0], adminTok, 10*time.Second); err != nil {
		return "", err
	}

	// Concurrent edits on both sides of the partition, including LWW and CNAME vs A conflicts.
	for i := range 5 {
		if _, err := r.api.putRRset(ctx, r.nodes[0].HTTPSURL, adminTok, zone,
			fmt.Sprintf("left-%d", i), "TXT", 120, []string{fmt.Sprintf(`"left-val-%d"`, i)}, "*"); err != nil {
			return "", err
		}
		if _, err := r.api.putRRset(ctx, r.nodes[2].HTTPSURL, adminTok, zone,
			fmt.Sprintf("right-%d", i), "TXT", 120, []string{fmt.Sprintf(`"right-val-%d"`, i)}, "*"); err != nil {
			return "", err
		}
	}
	if _, err := r.api.putRRset(ctx, r.nodes[0].HTTPSURL, adminTok, zone, "lww", "TXT", 120, []string{`"from-left"`}, "*"); err != nil {
		return "", err
	}
	if _, err := r.api.putRRset(ctx, r.nodes[1].HTTPSURL, adminTok, zone, "cname-race", "A", 120, []string{"192.0.2.55"}, "*"); err != nil {
		return "", err
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := r.api.putRRset(ctx, r.nodes[3].HTTPSURL, adminTok, zone, "lww", "TXT", 120, []string{`"from-right-newer"`}, "*"); err != nil {
		return "", err
	}
	if _, err := r.api.putRRset(ctx, r.nodes[4].HTTPSURL, adminTok, zone, "cname-race", "CNAME", 120, []string{"target.chaos.sync.test."}, "*"); err != nil {
		return "", err
	}

	// Random SIGKILL + restart cycles while writes happen on surviving nodes.
	rng := mrand.New(mrand.NewPCG(20261217, 165)) //nolint:gosec // G404: deterministic chaos seed for reproducible failure analysis
	for killRound := range 6 {
		victimIdx := 1 + rng.IntN(len(r.nodes)-1) // keep ns1 up during kills, then kill ns1 in round 5
		if killRound == 5 {
			victimIdx = 0
		}
		victim := &r.nodes[victimIdx]
		writerIdx := (victimIdx + 1) % len(r.nodes)

		if err := r.dockerExec(ctx, "kill", "-s", "KILL", victim.Container); err != nil {
			return "", fmt.Errorf("SIGKILL %s: %w", victim.Container, err)
		}
		// Write on a surviving node while victim is dead.
		if _, err := r.api.putRRset(ctx, r.nodes[writerIdx].HTTPSURL, adminTok, zone,
			fmt.Sprintf("kill-%d", killRound), "TXT", 120, []string{fmt.Sprintf(`"during-kill-%s"`, victim.Name)}, "*"); err != nil {
			return "", fmt.Errorf("write during kill round %d: %w", killRound, err)
		}
		time.Sleep(r.rotDelay / 2)
		if err := r.dockerExec(ctx, "start", victim.Container); err != nil {
			return "", fmt.Errorf("restart %s: %w", victim.Container, err)
		}
		if err := r.refreshNodeAfterRestart(ctx, victim); err != nil {
			return "", fmt.Errorf("refresh %s after restart: %w", victim.Name, err)
		}
		if err := r.waitNodeReady(ctx, *victim, 20*time.Second); err != nil {
			return "", fmt.Errorf("wait ready %s: %w", victim.Name, err)
		}
	}
	r.logf("sync [2/6 chaos]: completed 6 SIGKILL + restart cycles")

	// Heal the network partition and wait for all 5 nodes to converge.
	if err := r.proxy.heal(ctx); err != nil {
		return "", err
	}
	if err := r.waitAllSynchronized(ctx, r.nodes, adminTok, len(r.nodes)-1, 30*time.Second); err != nil {
		return "", fmt.Errorf("5 nodes did not converge after healing: %w", err)
	}

	// Join a fresh 6th server (ns6) with empty database to prove full snapshot recovery.
	ns6, err := r.startFreshNS6(ctx)
	if err != nil {
		return "", fmt.Errorf("start fresh ns6 for snapshot recovery: %w", err)
	}
	defer func() {
		_ = r.dockerExec(context.WithoutCancel(ctx), "rm", "-f", "-v", ns6.Container)
	}()

	all6 := append(slices.Clone(r.nodes), ns6)
	if err := r.waitNodeReady(ctx, ns6, 30*time.Second); err != nil {
		return "", fmt.Errorf("ns6 did not become ready after snapshot: %w", err)
	}
	if err := r.waitAllSynchronized(ctx, all6, adminTok, len(all6)-1, 30*time.Second); err != nil {
		return "", fmt.Errorf("6 nodes did not synchronize after ns6 snapshot: %w", err)
	}

	// Verify metrics prove a real snapshot was received by ns6.
	ns6Metrics, err := r.api.fetchMetrics(ctx, ns6.MetricsURL)
	if err != nil {
		return "", err
	}
	snapsRecv := parseMetricValue(ns6Metrics, "udns_sync_snapshots_received_total")
	if snapsRecv < 1 {
		return "", fmt.Errorf("ns6 udns_sync_snapshots_received_total = %v, want >= 1", snapsRecv)
	}
	r.logf("sync [2/6 chaos]: ns6 recovered via full snapshot (snapshots_received=%v)", snapsRecv)

	// Verify exact convergence across all 6 nodes: RRsets, DNS answers with DNSSEC, DNSSEC state, history.
	if err := r.verifyExactConvergence(ctx, all6, adminTok, zone); err != nil {
		return "", err
	}

	// Remove ns6 from the group via API so we have a genuinely removed server ID for Scenario 6.
	servers, err := r.api.listServers(ctx, r.nodes[0].HTTPSURL, adminTok)
	if err != nil {
		return "", err
	}
	var ns6ID, ns6Ver string
	for _, s := range servers {
		if strings.HasPrefix(s.Name, "ns6") {
			ns6ID, ns6Ver = s.ID, s.Version
			break
		}
	}
	if ns6ID == "" {
		return "", errors.New("ns6 not found in GET /api/v1/servers")
	}
	if err := r.dockerExec(ctx, "rm", "-f", "-v", ns6.Container); err != nil {
		return "", err
	}
	if err := r.api.removeServer(ctx, r.nodes[0].HTTPSURL, adminTok, ns6ID, ns6Ver); err != nil {
		return "", fmt.Errorf("remove ns6: %w", err)
	}
	if err := r.waitAllSynchronized(ctx, r.nodes, adminTok, len(r.nodes)-1, 20*time.Second); err != nil {
		return "", fmt.Errorf("5 nodes did not resync after ns6 removal: %w", err)
	}
	r.logf("sync [2/6 chaos]: exact convergence verified across 6 nodes (RRsets, DNSSEC, history) and ns6 (%s) removed", ns6ID)
	return ns6ID, nil
}

func (r *runner) waitDNSSECSigned(ctx context.Context, nodes []nodeConfig, fqdn string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		allOK := true
		for _, n := range nodes {
			rc, vals, hasRRSIG, err := queryAValues(ctx, n.DNSAddr, fqdn)
			if err != nil || rc != dns.RCodeNoError || len(vals) == 0 || !hasRRSIG {
				allOK = false
				break
			}
		}
		if allOK {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("DNSSEC RRSIG for %s not present on all %d nodes within %s", fqdn, len(nodes), timeout)
}

func (r *runner) waitPartialState(ctx context.Context, node nodeConfig, token string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := r.api.getStatus(ctx, node.HTTPSURL, token)
		if err == nil && (st.State == "partial" || st.State == "isolated") {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("%s did not enter partial/isolated state during partition", node.Name)
}

func (r *runner) waitNodeReady(ctx context.Context, node nodeConfig, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		code, err := r.api.checkReadyz(ctx, node.MetricsURL)
		if err == nil && code == 200 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("%s did not return 200 on /readyz within %s", node.Name, timeout)
}

func (r *runner) waitStatusWarning(ctx context.Context, node nodeConfig, token, wantCode string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var (
		lastWarnings []apiWarning
		lastErr      error
	)
	for {
		st, err := r.api.getStatus(ctx, node.HTTPSURL, token)
		if err == nil {
			lastErr = nil
			lastWarnings = st.Warnings
			for _, w := range st.Warnings {
				if w.Code == wantCode {
					return nil
				}
			}
		} else {
			lastErr = err
		}
		if !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	if lastErr != nil {
		return fmt.Errorf("GET /status on %s failed while waiting for warning %q: %w", node.Name, wantCode, lastErr)
	}
	return fmt.Errorf("GET /status warnings %+v missing %s within %s", lastWarnings, wantCode, timeout)
}

func (r *runner) verifyExactConvergence(ctx context.Context, nodes []nodeConfig, token, zone string) error {
	if err := r.waitDNSSECSigned(ctx, nodes, "base."+zone+".", 20*time.Second); err != nil {
		return err
	}

	canonicalRRsets := func(items []apiRRset) string {
		var lines []string
		for _, it := range items {
			recs := slices.Clone(it.Records)
			if it.Type == "SOA" {
				// F15 (D-0062): monotonic SOA serial (max(unix_sec, prev+1)) is computed locally per
				// node as batches are applied, so concurrent partitions/snapshots may yield local
				// serials differing by a few increments while all authoritative zone data converges.
				for i, rec := range recs {
					if fields := strings.Fields(rec); len(fields) == 7 {
						fields[2] = "<serial>"
						recs[i] = strings.Join(fields, " ")
					}
				}
			}
			slices.Sort(recs)
			lines = append(lines, fmt.Sprintf("%s|%s|%d|%v|%s", it.Name, it.Type, it.TTL, it.Active, strings.Join(recs, ",")))
		}
		slices.Sort(lines)
		return strings.Join(lines, "\n")
	}

	canonicalDNSSECKeys := func(ds apiDNSSEC) []string {
		out := make([]string, len(ds.Keys))
		for i, k := range ds.Keys {
			out[i] = fmt.Sprintf("%d|%s|%s", k.KeyTag, k.State, k.DNSKEY)
		}
		slices.Sort(out)
		return out
	}

	refRRsets, err := r.api.listAllRRsets(ctx, nodes[0].HTTPSURL, token, zone)
	if err != nil {
		return err
	}
	refSnap := canonicalRRsets(refRRsets)

	refDNSSEC, err := r.api.getDNSSEC(ctx, nodes[0].HTTPSURL, token, zone)
	if err != nil {
		return err
	}
	if len(refDNSSEC.Keys) == 0 {
		return fmt.Errorf("expected DNSSEC keys on %s, got state=%s", nodes[0].Name, refDNSSEC.State)
	}
	refDSKeys := canonicalDNSSECKeys(refDNSSEC)

	refHist, err := r.api.listHistory(ctx, nodes[0].HTTPSURL, token, zone)
	if err != nil {
		return err
	}
	histIDs := func(entries []apiHistoryEntry) []string {
		out := make([]string, len(entries))
		for i, e := range entries {
			out[i] = e.Batch
		}
		slices.Sort(out)
		return out
	}
	refHistIDs := histIDs(refHist)
	if len(refHistIDs) < 10 {
		return fmt.Errorf("expected rich history on %s, got %d entries", nodes[0].Name, len(refHistIDs))
	}

	for _, n := range nodes[1:] {
		gotRR, err := r.api.listAllRRsets(ctx, n.HTTPSURL, token, zone)
		if err != nil {
			return fmt.Errorf("listAllRRsets on %s: %w", n.Name, err)
		}
		if gotSnap := canonicalRRsets(gotRR); gotSnap != refSnap {
			return fmt.Errorf("RRset divergence between %s and %s:\n--- %s ---\n%s\n--- %s ---\n%s",
				nodes[0].Name, n.Name, nodes[0].Name, refSnap, n.Name, gotSnap)
		}
		gotDS, err := r.api.getDNSSEC(ctx, n.HTTPSURL, token, zone)
		if err != nil {
			return err
		}
		if gotDS.State != refDNSSEC.State || gotDS.Denial != refDNSSEC.Denial || !slices.Equal(canonicalDNSSECKeys(gotDS), refDSKeys) {
			return fmt.Errorf("DNSSEC divergence between %s (%+v) and %s (%+v)", nodes[0].Name, refDNSSEC, n.Name, gotDS)
		}
		gotHist, err := r.api.listHistory(ctx, n.HTTPSURL, token, zone)
		if err != nil {
			return err
		}
		if !slices.Equal(histIDs(gotHist), refHistIDs) {
			return fmt.Errorf("history divergence between %s (%d) and %s (%d)",
				nodes[0].Name, len(refHistIDs), n.Name, len(gotHist))
		}
	}

	// Verify live DNS answers with DO=1 agree on LWW winner, partition records, and CNAME-vs-A conflict across all nodes.
	for _, checkName := range []struct {
		fqdn string
		want string
	}{
		{"left-0." + zone + ".", `"left-val-0"`},
		{"right-0." + zone + ".", `"right-val-0"`},
		{"lww." + zone + ".", `"from-right-newer"`},
	} {
		for _, n := range nodes {
			rc, vals, hasRRSIG, err := queryTXTValues(ctx, n.DNSAddr, checkName.fqdn)
			if err != nil || rc != dns.RCodeNoError || !slices.Contains(vals, checkName.want) || !hasRRSIG {
				return fmt.Errorf("DNS convergence failed on %s for %s: rc=%v vals=%v rrsig=%v err=%w",
					n.Name, checkName.fqdn, rc, vals, hasRRSIG, err)
			}
		}
	}

	cnameFQDN := "cname-race." + zone + "."
	wantTarget := "target." + zone + "."
	var refARCode dns.RCode
	for i, n := range nodes {
		rc, cnames, hasRRSIG, err := queryCNAMEValues(ctx, n.DNSAddr, cnameFQDN)
		if err != nil || rc != dns.RCodeNoError || !slices.Equal(cnames, []string{wantTarget}) || !hasRRSIG {
			return fmt.Errorf("DNS CNAME convergence failed on %s for %s: rc=%v cnames=%v rrsig=%v err=%w",
				n.Name, cnameFQDN, rc, cnames, hasRRSIG, err)
		}
		aRC, aCNAMEs, aAddrs, aRRSIG, err := queryCNAMEAnswerForA(ctx, n.DNSAddr, cnameFQDN)
		if err != nil || (aRC != dns.RCodeNoError && aRC != dns.RCodeNXDomain) ||
			!slices.Equal(aCNAMEs, []string{wantTarget}) || len(aAddrs) != 0 || !aRRSIG {
			return fmt.Errorf("DNS A/CNAME conflict convergence failed on %s for %s: rc=%v cnames=%v addrs=%v rrsig=%v err=%w",
				n.Name, cnameFQDN, aRC, aCNAMEs, aAddrs, aRRSIG, err)
		}
		if i == 0 {
			refARCode = aRC
		} else if aRC != refARCode {
			return fmt.Errorf("DNS A/CNAME RCode divergence for %s: %s=%v vs %s=%v",
				cnameFQDN, nodes[0].Name, refARCode, n.Name, aRC)
		}
	}
	return nil
}

// Scenario 3: Stalled/slow peer that stops reading TCP socket must not slow writes or stall group (specs/008:151).
func (r *runner) runSlowPeerScenario(ctx context.Context, cookie, adminTok string) error {
	r.logf("sync [3/6 slow-peer]: measuring baseline writes, then attaching stalled TCP peer")
	const zone = "slow.sync.test"
	if err := r.api.createZone(ctx, r.nodes[0].HTTPSURL, adminTok, zone); err != nil {
		return err
	}

	// Create 16 admin tokens to sustain burst writes without hitting the 20 req/s per-token limit.
	tokens := make([]string, 16)
	for i := range tokens {
		tok, err := r.api.createAdminToken(ctx, r.nodes[0].HTTPSURL, cookie, fmt.Sprintf("slow-burst-%d", i))
		if err != nil {
			return err
		}
		tokens[i] = tok
	}
	if err := r.waitAllSynchronized(ctx, r.nodes, adminTok, len(r.nodes)-1, 15*time.Second); err != nil {
		return err
	}

	// Measure baseline write latency on ns1 (30 writes).
	baseSamples := make([]time.Duration, 0, 30)
	for i := range 30 {
		t0 := time.Now()
		if _, err := r.api.putRRset(ctx, r.nodes[0].HTTPSURL, tokens[i%len(tokens)], zone,
			fmt.Sprintf("base-%d", i), "TXT", 60, []string{`"baseline"`}, "*"); err != nil {
			return err
		}
		baseSamples = append(baseSamples, time.Since(t0))
	}
	baseSum := summarizeLatencies(baseSamples, time.Second)

	metricsBefore, err := r.api.fetchMetrics(ctx, r.nodes[0].MetricsURL)
	if err != nil {
		return err
	}
	dropsBefore := parseMetricValue(metricsBefore, "udns_sync_slow_peer_drops_total")

	// Attach a stalled peer directly on the Docker bridge network (bypassing host TCP proxy buffers)
	// that completes handshake+have and then stops reading completely.
	stalledContainer := strings.TrimSuffix(r.cfg.NS6.Container, "-ns6") + "-stalled"
	_ = r.dockerExec(ctx, "rm", "-f", stalledContainer)
	if err := r.dockerExec(ctx,
		"run", "-d", "--pull", "never",
		"--name", stalledContainer,
		"--network", r.cfg.Network,
		"--user", "10001:10001",
		"--read-only", "--ipc", "none",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--cpus", "1", "--memory", "64m", "--memory-swap", "64m", "--pids-limit", "64",
		r.cfg.Image, "/sync", "stall",
		"-target", "ns1:2054",
		"-secret", r.cfg.GroupSecret,
		"-server-id", store.ServerID(0x51a11ed000000001).String(),
	); err != nil {
		return fmt.Errorf("start stalled peer container: %w", err)
	}
	defer func() {
		_ = r.dockerExec(context.WithoutCancel(ctx), "rm", "-f", stalledContainer)
	}()

	// Wait briefly for the stalled peer to complete its TLS 1.3 + auth + hello + have handshake.
	time.Sleep(r.rotDelay * 2)

	// Issue large batches (~64 KB each -> > 22 MB total, > 256 outbound queue frames) on ns1
	// using 4 parallel workers (each well below the per-token rate limit) so the kernel socket
	// buffer and outbound queue overflow rapidly before the 15s read timeout expires.
	totalBatches := r.slowBatches
	if totalBatches <= 0 {
		totalBatches = 360
	}
	pad := strings.Repeat("s", 220)
	payloads := []string{
		`"a-` + pad + `" "` + pad + `"`,
		`"b-` + pad + `" "` + pad + `"`,
		`"c-` + pad + `" "` + pad + `"`,
		`"d-` + pad + `" "` + pad + `"`,
	}
	var (
		sampleMu     sync.Mutex
		burstSamples = make([]time.Duration, 0, totalBatches)
		workCh       = make(chan int, totalBatches)
		errCh        = make(chan error, 4)
		wg           sync.WaitGroup
	)
	for i := range totalBatches {
		workCh <- i
	}
	close(workCh)
	for range 4 {
		wg.Go(func() {
			for i := range workCh {
				changes := make([]batchChange, 32)
				for j := range changes {
					changes[j] = batchChange{
						Op:      "put",
						Name:    fmt.Sprintf("sp-%d-%d", i, j),
						Type:    "TXT",
						TTL:     60,
						Records: payloads,
					}
				}
				t0 := time.Now()
				if err := r.api.createBatch(ctx, r.nodes[0].HTTPSURL, tokens[i%len(tokens)], zone, changes); err != nil {
					select {
					case errCh <- fmt.Errorf("burst batch %d: %w", i, err):
					default:
					}
					return
				}
				d := time.Since(t0)
				sampleMu.Lock()
				burstSamples = append(burstSamples, d)
				sampleMu.Unlock()
			}
		})
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		return err
	}
	burstSum := summarizeLatencies(burstSamples, time.Second)

	// Confirm ns1 dropped the slow peer cleanly.
	var dropsAfter float64
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		m, err := r.api.fetchMetrics(ctx, r.nodes[0].MetricsURL)
		if err == nil {
			dropsAfter = parseMetricValue(m, "udns_sync_slow_peer_drops_total")
			if dropsAfter > dropsBefore {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}

	r.logf("sync [3/6 slow-peer]: baseline p50=%s p99=%s | with-stalled-peer p50=%s p99=%s max=%s | slow_peer_drops %.0f->%.0f",
		baseSum.P50.Round(time.Millisecond), baseSum.P99.Round(time.Millisecond),
		burstSum.P50.Round(time.Millisecond), burstSum.P99.Round(time.Millisecond), burstSum.Max.Round(time.Millisecond),
		dropsBefore, dropsAfter)

	if dropsAfter <= dropsBefore {
		return fmt.Errorf("expected udns_sync_slow_peer_drops_total to increase (before=%v after=%v)", dropsBefore, dropsAfter)
	}
	// Writes must never stall waiting for the slow peer (read timeout is 15s; writes stay well under 2s).
	if burstSum.Max > 2*time.Second || burstSum.P99 > max(500*time.Millisecond, baseSum.P99*6) {
		return fmt.Errorf("writes degraded with stalled peer: p99=%s max=%s (baseline p99=%s)",
			burstSum.P99, burstSum.Max, baseSum.P99)
	}

	// Confirm healthy peers still receive the final write and stay synchronized.
	if _, err := r.api.putRRset(ctx, r.nodes[0].HTTPSURL, adminTok, zone, "after-slow", "TXT", 60, []string{`"healthy"`}, "*"); err != nil {
		return err
	}
	if err := r.waitDNSRecordOnAll(ctx, r.nodes, "after-slow."+zone+".", `"healthy"`, 15*time.Second); err != nil {
		return err
	}
	return r.waitAllSynchronized(ctx, r.nodes, adminTok, len(r.nodes)-1, 20*time.Second)
}

// Scenario 4: Zero-downtime group secret rotation on 3 real servers via SIGHUP (specs/008:153).
func (r *runner) runSecretRotationScenario(ctx context.Context) error {
	r.logf("sync [4/6 secret-rotation]: rotating group_secret across 3 real servers via SIGHUP")
	rotNodes := r.cfg.RotNodes
	if len(rotNodes) != 3 {
		return fmt.Errorf("expected 3 rotation servers, got %d", len(rotNodes))
	}

	cookie, err := r.api.signIn(ctx, rotNodes[0].HTTPSURL, r.cfg.AdminUser, r.cfg.AdminPass)
	if err != nil {
		return fmt.Errorf("rot login: %w", err)
	}
	tok, err := r.api.createAdminToken(ctx, rotNodes[0].HTTPSURL, cookie, "rot-e2e")
	if err != nil {
		return err
	}
	if err := r.waitAllSynchronized(ctx, rotNodes, tok, 2, 25*time.Second); err != nil {
		return fmt.Errorf("rotation group initial sync: %w", err)
	}
	const zone = "rotate.sync.test"
	if err := r.api.createZone(ctx, rotNodes[0].HTTPSURL, tok, zone); err != nil {
		return err
	}
	if _, err := r.api.putRRset(ctx, rotNodes[0].HTTPSURL, tok, zone, "before", "TXT", 60, []string{`"s1"`}, "*"); err != nil {
		return err
	}
	if err := r.waitDNSRecordOnAll(ctx, rotNodes, "before."+zone+".", `"s1"`, 10*time.Second); err != nil {
		return err
	}

	// Background monitor polls peers_connected on all 3 nodes every 100 ms to measure max disconnect duration.
	monCtx, stopMon := context.WithCancel(ctx)
	var (
		monWG         sync.WaitGroup
		monMu         sync.Mutex
		maxDisconnect time.Duration
	)
	monWG.Go(func() {
		discStart := make([]time.Time, len(rotNodes))
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-monCtx.Done():
				return
			case <-ticker.C:
				now := time.Now()
				for i, n := range rotNodes {
					st, err := r.api.getStatus(monCtx, n.HTTPSURL, tok)
					if err != nil && monCtx.Err() != nil {
						return
					}
					disconnected := err != nil || st.PeersConnected < 2
					if disconnected {
						if discStart[i].IsZero() {
							discStart[i] = now
						}
						d := now.Sub(discStart[i])
						monMu.Lock()
						if d > maxDisconnect {
							maxDisconnect = d
						}
						monMu.Unlock()
					} else {
						discStart[i] = time.Time{}
					}
				}
			}
		}
	})

	// Phase 1: add new secret as current and old secret as previous, one server at a time, sending SIGHUP.
	for i, n := range rotNodes {
		if err := writeRotationConfig(n.ConfigDir, r.cfg.RotSecret2, r.cfg.RotSecret1); err != nil {
			stopMon()
			monWG.Wait()
			return err
		}
		if err := r.dockerExec(ctx, "kill", "-s", "HUP", n.Container); err != nil {
			stopMon()
			monWG.Wait()
			return fmt.Errorf("SIGHUP phase 1 on %s: %w", n.Name, err)
		}
		time.Sleep(r.rotDelay)
		// Write during mixed-secret state to prove uninterrupted replication.
		if _, err := r.api.putRRset(ctx, n.HTTPSURL, tok, zone,
			fmt.Sprintf("mid-%d", i), "TXT", 60, []string{fmt.Sprintf(`"mixed-%d"`, i)}, "*"); err != nil {
			stopMon()
			monWG.Wait()
			return err
		}
		if err := r.waitDNSRecordOnAll(ctx, rotNodes, fmt.Sprintf("mid-%d.%s.", i, zone), fmt.Sprintf(`"mixed-%d"`, i), 10*time.Second); err != nil {
			stopMon()
			monWG.Wait()
			return err
		}
	}
	if err := r.waitAllSynchronized(ctx, rotNodes, tok, 2, 15*time.Second); err != nil {
		stopMon()
		monWG.Wait()
		return fmt.Errorf("phase 1 resync: %w", err)
	}

	// Phase 2: remove previous secret on all 3 servers, sending SIGHUP.
	for _, n := range rotNodes {
		if err := writeRotationConfig(n.ConfigDir, r.cfg.RotSecret2, ""); err != nil {
			stopMon()
			monWG.Wait()
			return err
		}
		if err := r.dockerExec(ctx, "kill", "-s", "HUP", n.Container); err != nil {
			stopMon()
			monWG.Wait()
			return fmt.Errorf("SIGHUP phase 2 on %s: %w", n.Name, err)
		}
		time.Sleep(r.rotDelay)
	}

	if err := r.waitAllSynchronized(ctx, rotNodes, tok, 2, 15*time.Second); err != nil {
		stopMon()
		monWG.Wait()
		return fmt.Errorf("phase 2 resync: %w", err)
	}
	if _, err := r.api.putRRset(ctx, rotNodes[2].HTTPSURL, tok, zone, "after", "TXT", 60, []string{`"s2-only"`}, "*"); err != nil {
		stopMon()
		monWG.Wait()
		return err
	}
	if err := r.waitDNSRecordOnAll(ctx, rotNodes, "after."+zone+".", `"s2-only"`, 10*time.Second); err != nil {
		stopMon()
		monWG.Wait()
		return err
	}

	stopMon()
	monWG.Wait()

	// Verify retired secret (RotSecret1) is now rejected on the sync channel!
	if err := assertAuthRejected(ctx, rotNodes[0].SyncAddr, []byte(r.cfg.RotSecret1), "auth_failed"); err != nil {
		return fmt.Errorf("retired secret was not rejected after rotation: %w", err)
	}

	r.logf("sync [4/6 secret-rotation]: passed (max_disconnect=%s <= 5s, retired secret rejected)", maxDisconnect.Round(time.Millisecond))
	if maxDisconnect > 5*time.Second {
		return fmt.Errorf("secret rotation disconnect exceeded 5s limit: %s", maxDisconnect)
	}
	return nil
}

// Scenario 5: Bidirectional compatibility with previous minor protocol version (PreviousProtocolVersion <-> ProtocolVersion)
// and clear refusal of incompatible protocol versions (specs/008:154).
func (r *runner) runVersionCompatScenario(ctx context.Context, adminTok string) error {
	r.logf("sync [5/6 version-compat]: testing bidirectional v%d <-> v%d sync and incompatible version refusal",
		usync.PreviousProtocolVersion, usync.ProtocolVersion)

	const zone = "compat.sync.test"
	if err := r.api.createZone(ctx, r.nodes[0].HTTPSURL, adminTok, zone); err != nil {
		return err
	}
	if err := r.waitAllSynchronized(ctx, r.nodes, adminTok, len(r.nodes)-1, 15*time.Second); err != nil {
		return err
	}

	// Start a real in-process sync.Engine speaking ONLY PreviousProtocolVersion (e.g. v3).
	tmpDir, err := os.MkdirTemp("", "udns-sync-prev-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	prevStore, err := store.Open(ctx, tmpDir)
	if err != nil {
		return fmt.Errorf("open v%d store: %w", usync.PreviousProtocolVersion, err)
	}
	defer func() { _ = prevStore.Close() }()

	prevEngine, err := usync.New(usync.Options{
		Store:       prevStore,
		ServerName:  fmt.Sprintf("v%d-compat-peer.sync.test", usync.PreviousProtocolVersion),
		Software:    "0.19.1-compat",
		Listen:      "127.0.0.1:0",
		Peers:       []string{r.nodes[0].SyncAddr},
		GroupSecret: []byte(r.cfg.GroupSecret),
		ProtocolMin: usync.PreviousProtocolVersion,
		ProtocolMax: usync.PreviousProtocolVersion,
	})
	if err != nil {
		return fmt.Errorf("create v%d engine: %w", usync.PreviousProtocolVersion, err)
	}
	if err := prevEngine.Start(ctx); err != nil {
		return fmt.Errorf("start v%d engine: %w", usync.PreviousProtocolVersion, err)
	}
	prevStopped := false
	stopPrev := func() {
		if !prevStopped {
			prevStopped = true
			shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = prevEngine.Stop(shutCtx)
		}
	}
	defer stopPrev()

	// Wait for previous-version peer to complete initial copy from ns1 (current ProtocolVersion).
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if prevStore.FirstCopyDone() && prevEngine.Status().PeersConnected >= 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !prevStore.FirstCopyDone() {
		return fmt.Errorf("v%d peer did not complete initial copy from v%d server (status=%+v)",
			usync.PreviousProtocolVersion, usync.ProtocolVersion, prevEngine.Status())
	}

	// Verify v5 item replication (managed PQC key) between v5 peers (ns1 -> ns2) while the v4
	// peer is connected, AND prove anti-HOL: a normal RRset written AFTER the withheld v5 item
	// still replicates cleanly to the v4 peer with 0 invalid_batches (specs/025, D-0034).
	code, raw, _, err := r.api.doJSON(ctx, "POST", r.nodes[0].HTTPSURL+"/api/v1/zones/"+zone+"/keys", "", adminTok, "", map[string]any{
		"key_id":    "sync-v5-pqc",
		"algorithm": "ml-dsa-65",
	})
	if err != nil || (code != 201 && code != 200) {
		return fmt.Errorf("create v5 managed key on %s: status=%d err=%w body=%s", r.nodes[0].Name, code, err, string(raw))
	}
	v5Synced := false
	deadline = time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		gc, _, _, gErr := r.api.doJSON(ctx, "GET", r.nodes[1].HTTPSURL+"/api/v1/zones/"+zone+"/keys/sync-v5-pqc", "", adminTok, "", nil)
		if gErr == nil && gc == 200 {
			v5Synced = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !v5Synced {
		return fmt.Errorf("v5 managed key sync-v5-pqc did not replicate from %s to %s", r.nodes[0].Name, r.nodes[1].Name)
	}

	// Direction 1: current ProtocolVersion (ns1) -> previous-version peer (after withheld v5 item).
	if _, err := r.api.putRRset(ctx, r.nodes[0].HTTPSURL, adminTok, zone, "from-curr", "TXT", 60, []string{`"hello-prev"`}, "*"); err != nil {
		return err
	}
	zName, err := dns.ParseName(zone)
	if err != nil {
		return err
	}
	fromCurrName, err := dns.ParseName("from-curr." + zone)
	if err != nil {
		return err
	}
	currToPrevOK := false
	deadline = time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		it, gErr := prevStore.Item(ctx, store.Key{Kind: store.KindRRset, Zone: zName, Name: fromCurrName, Type: dns.TypeTXT})
		if gErr == nil && it.Value.RRset != nil {
			for rec := range it.Value.RRset.Records() {
				if strings.Contains(string(dns.AppendData(nil, dns.TypeTXT, rec.Data)), "hello-prev") {
					currToPrevOK = true
					break
				}
			}
			if currToPrevOK {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !currToPrevOK {
		return fmt.Errorf("v%d -> v%d synchronization failed: from-curr TXT not received by v%d peer",
			usync.ProtocolVersion, usync.PreviousProtocolVersion, usync.PreviousProtocolVersion)
	}
	if _, kErr := prevStore.Item(ctx, store.Key{Kind: store.KindManagedKey, Zone: zName, ID: "sync-v5-pqc"}); !errors.Is(kErr, store.ErrNotFound) {
		return fmt.Errorf("v%d peer unexpectedly received withheld v%d KindManagedKey item (err=%w)",
			usync.PreviousProtocolVersion, usync.ProtocolVersion, kErr)
	}
	if mText, mErr := r.api.fetchMetrics(ctx, r.nodes[0].MetricsURL); mErr != nil {
		return mErr
	} else if inv := parseMetricValue(mText, "udns_sync_invalid_batches_total"); inv != 0 {
		return fmt.Errorf("%s reported udns_sync_invalid_batches_total=%.0f during v%d<->v%d sync, want 0",
			r.nodes[0].Name, inv, usync.PreviousProtocolVersion, usync.ProtocolVersion)
	}

	// Direction 2: previous-version peer -> current ProtocolVersion (ns1 and ns2).
	fromPrevName, err := dns.ParseName("from-prev." + zone)
	if err != nil {
		return err
	}
	rdata, err := dns.ParseData(dns.TypeTXT, `"hello-curr"`, zName)
	if err != nil {
		return err
	}
	rrset, err := dns.NewRRset(fromPrevName, dns.TypeTXT, 60, [][]byte{rdata})
	if err != nil {
		return err
	}
	_, err = prevStore.Commit(ctx, store.Edit{
		Author: "prev-compat",
		Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:   store.Key{Kind: store.KindRRset, Zone: zName, Name: fromPrevName, Type: dns.TypeTXT},
			Value: store.Value{RRset: &rrset},
		}},
	})
	if err != nil {
		return fmt.Errorf("commit on v%d store: %w", usync.PreviousProtocolVersion, err)
	}

	if err := r.waitDNSRecordOnAll(ctx, r.nodes[:2], "from-prev."+zone+".", `"hello-curr"`, 15*time.Second); err != nil {
		return fmt.Errorf("v%d -> v%d synchronization failed: %w", usync.PreviousProtocolVersion, usync.ProtocolVersion, err)
	}

	// Stop previous-version peer and remove it from the server list so the 5-node mesh stays clean.
	prevID := prevStore.ServerID().String()
	stopPrev()
	servers, err := r.api.listServers(ctx, r.nodes[0].HTTPSURL, adminTok)
	if err != nil {
		return err
	}
	for _, s := range servers {
		if s.ID == prevID {
			if err := r.api.removeServer(ctx, r.nodes[0].HTTPSURL, adminTok, s.ID, s.Version); err != nil {
				return fmt.Errorf("remove v%d peer: %w", usync.PreviousProtocolVersion, err)
			}
			break
		}
	}

	// Part B: Incompatible protocol version (99..99) must be rejected clearly with incompatible_version.
	groupID, err := discoverGroupID(ctx, r.nodes[0].SyncAddr, []byte(r.cfg.GroupSecret))
	if err != nil {
		return err
	}
	tc, ekm, err := dialSyncTLS13(ctx, r.nodes[0].SyncAddr)
	if err != nil {
		return err
	}
	defer func() { _ = tc.Close() }()
	if _, err := performWireAuth(tc, ekm, []byte(r.cfg.GroupSecret)); err != nil {
		return err
	}
	inst := make([]byte, 16)
	_, _ = rand.Read(inst)
	badHello, err := encodeWireFrame("hello", wireHello{
		ProtocolMin: 99,
		ProtocolMax: 99,
		GroupID:     groupID,
		ServerID:    store.ServerID(0x9999000000000099).String(),
		InstanceID:  inst,
		ServerName:  "future-v99.sync.test",
		Software:    "99.0.0",
		TimeMS:      time.Now().UnixMilli(),
	})
	if err != nil {
		return err
	}
	if err := writeAllBytes(tc, badHello); err != nil {
		return err
	}
	we, err := expectWireError(tc, "incompatible_version")
	if err != nil {
		return fmt.Errorf("incompatible protocol version not properly refused: %w", err)
	}
	if !strings.Contains(we.Detail, "99") {
		return fmt.Errorf("incompatible_version detail %q does not mention peer version", we.Detail)
	}

	// Verify /api/v1/status surfaces the incompatible_version warning.
	// Poll because the server sends the wire error before its inbound goroutine records the warning.
	if err := r.waitStatusWarning(ctx, r.nodes[0], adminTok, "incompatible_version", 5*time.Second); err != nil {
		return err
	}

	r.logf("sync [5/6 version-compat]: passed (bidirectional v%d<->v%d verified; v99 refused with incompatible_version)",
		usync.PreviousProtocolVersion, usync.ProtocolVersion)
	return nil
}

// Scenario 6: Channel security analysis and attack proof against real udns-server (D-0012, specs/008:152).
func (r *runner) runSecurityD0012Scenario(ctx context.Context, adminTok, removedServerID string) error {
	r.logf("sync [6/6 security-d0012]: running channel attack proofs against real server %s", r.nodes[0].Name)
	target := r.nodes[0].SyncAddr
	secret := []byte(r.cfg.GroupSecret)

	mBefore, err := r.api.fetchMetrics(ctx, r.nodes[0].MetricsURL)
	if err != nil {
		return err
	}
	authFailBefore := parseMetricValue(mBefore, "udns_sync_auth_failures_total")

	// 6.1 TLS < 1.3 MUST be refused.
	{
		dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		var d net.Dialer
		raw, err := d.DialContext(dialCtx, "tcp", target)
		if err != nil {
			cancel()
			return fmt.Errorf("TLS 1.2 dial: %w", err)
		}
		tc := tls.Client(raw, &tls.Config{
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // G402: testing TLS 1.2 refusal
		})
		hsErr := tc.HandshakeContext(dialCtx)
		_ = tc.Close()
		cancel()
		if hsErr == nil {
			return errors.New("D-0012 VIOLATION: server accepted TLS 1.2 connection")
		}
	}

	// 6.2 Any message sent before auth MUST be refused with auth_required.
	{
		tc, _, err := dialSyncTLS13(ctx, target)
		if err != nil {
			return err
		}
		f, _ := encodeWireFrame("hello", wireHello{ProtocolMin: usync.PreviousProtocolVersion, ProtocolMax: usync.ProtocolVersion, ServerID: "0000000000000001"})
		_ = writeAllBytes(tc, f)
		_, err = expectWireError(tc, "auth_required")
		_ = tc.Close()
		if err != nil {
			return fmt.Errorf("message before auth: %w", err)
		}
	}

	// 6.3 Wrong group secret MUST be refused with auth_failed.
	if err := assertAuthRejected(ctx, target, []byte("wrong-secret-"+strings.Repeat("x", 48)), "auth_failed"); err != nil {
		return fmt.Errorf("wrong secret: %w", err)
	}

	// 6.4 Replaying a valid HMAC captured from TLS session 1 onto TLS session 2 MUST be refused.
	{
		tc1, ekm1, err := dialSyncTLS13(ctx, target)
		if err != nil {
			return err
		}
		capturedClientAuth := wireAuth{MAC: computeWireMAC(secret, ekm1, wireRoleClient)}
		if _, err := performWireAuth(tc1, ekm1, secret); err != nil {
			_ = tc1.Close()
			return fmt.Errorf("session 1 valid auth failed: %w", err)
		}
		_ = tc1.Close()

		tc2, ekm2, err := dialSyncTLS13(ctx, target)
		if err != nil {
			return err
		}
		if bytes.Equal(ekm1, ekm2) {
			_ = tc2.Close()
			return errors.New("two TLS 1.3 sessions produced identical exported keying material")
		}
		replayFrame, _ := encodeWireFrame("auth", capturedClientAuth)
		_ = writeAllBytes(tc2, replayFrame)
		_, err = expectWireError(tc2, "auth_failed")
		_ = tc2.Close()
		if err != nil {
			return fmt.Errorf("cross-session HMAC replay: %w", err)
		}
	}

	// 6.5 Role reflection attack (reflecting server's own auth MAC back as client auth) MUST be refused.
	{
		tc, _, err := dialSyncTLS13(ctx, target)
		if err != nil {
			return err
		}
		srvEnv, err := readWireFrame(tc)
		if err != nil || srvEnv.Type != "auth" {
			_ = tc.Close()
			return fmt.Errorf("reflection read server auth: env=%q err=%w", srvEnv.Type, err)
		}
		reflected, err := encodeWireFrame("auth", srvEnv.Body)
		if err != nil {
			_ = tc.Close()
			return err
		}
		_ = writeAllBytes(tc, reflected)
		_, err = expectWireError(tc, "auth_failed")
		_ = tc.Close()
		if err != nil {
			return fmt.Errorf("role reflection attack: %w", err)
		}
	}

	// 6.6 Active MITM with attacker's own certificate MUST be refused by both client and server
	// (both wire client and real internal/sync.Engine victim against real ns1).
	mBeforeMITM, err := r.api.fetchMetrics(ctx, r.nodes[0].MetricsURL)
	if err != nil {
		return err
	}
	mitmAuthFailBefore := parseMetricValue(mBeforeMITM, "udns_sync_auth_failures_total")
	if err := runMITMProof(ctx, target, secret); err != nil {
		return fmt.Errorf("MITM proof: %w", err)
	}
	mAfterMITM, err := r.api.fetchMetrics(ctx, r.nodes[0].MetricsURL)
	if err != nil {
		return err
	}
	mitmAuthFailAfter := parseMetricValue(mAfterMITM, "udns_sync_auth_failures_total")
	if mitmAuthFailAfter < mitmAuthFailBefore+2 {
		return fmt.Errorf("MITM proof: udns_sync_auth_failures_total increased from %.0f to %.0f (want >= +2)",
			mitmAuthFailBefore, mitmAuthFailAfter)
	}

	// 6.7 Removed server identity MUST be refused with server_removed even with valid secret.
	{
		groupID, err := discoverGroupID(ctx, target, secret)
		if err != nil {
			return err
		}
		tc, ekm, err := dialSyncTLS13(ctx, target)
		if err != nil {
			return err
		}
		if _, err := performWireAuth(tc, ekm, secret); err != nil {
			_ = tc.Close()
			return err
		}
		inst := make([]byte, 16)
		_, _ = rand.Read(inst)
		hf, _ := encodeWireFrame("hello", wireHello{
			ProtocolMin: usync.PreviousProtocolVersion,
			ProtocolMax: usync.ProtocolVersion,
			GroupID:     groupID,
			ServerID:    removedServerID,
			InstanceID:  inst,
			ServerName:  "removed-ns6.sync.test",
			TimeMS:      time.Now().UnixMilli(),
		})
		_ = writeAllBytes(tc, hf)
		_, err = expectWireError(tc, "server_removed")
		_ = tc.Close()
		if err != nil {
			return fmt.Errorf("removed server (%s) not rejected: %w", removedServerID, err)
		}
	}

	// 6.8 Malformed frames and > 4 MiB frames MUST be rejected without crashing the server.
	malformedCases := []struct {
		name string
		raw  []byte
	}{
		{"zero-length", []byte{0, 0, 0, 0}},
		{"over-4MiB", func() []byte {
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], store.MaxWireMessageSize+1)
			return hdr[:]
		}()},
		{"invalid-utf8", []byte{0, 0, 0, 4, 0xff, 0xfe, 0xfd, 0xfc}},
		{"bad-json", []byte{0, 0, 0, 9, '{', 'n', 'o', 't', '-', 'j', 's', 'o', 'n'}},
		{"short-mac-auth", func() []byte {
			f, _ := encodeWireFrame("auth", wireAuth{MAC: []byte{1, 2, 3}})
			return f
		}()},
	}
	for _, mc := range malformedCases {
		tc, _, err := dialSyncTLS13(ctx, target)
		if err != nil {
			return fmt.Errorf("malformed case %s dial: %w", mc.name, err)
		}
		_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
		_ = writeAllBytes(tc, mc.raw)
		// Drain until server closes or sends error frame.
		buf := make([]byte, 4096)
		for {
			_, rErr := tc.Read(buf)
			if rErr != nil {
				break
			}
		}
		_ = tc.Close()
	}

	// Verify auth_failures metric incremented and server stayed completely healthy.
	mAfter, err := r.api.fetchMetrics(ctx, r.nodes[0].MetricsURL)
	if err != nil {
		return err
	}
	authFailAfter := parseMetricValue(mAfter, "udns_sync_auth_failures_total")
	if authFailAfter < authFailBefore+6 {
		return fmt.Errorf("udns_sync_auth_failures_total increased only from %.0f to %.0f (want >= +6)", authFailBefore, authFailAfter)
	}
	code, err := r.api.checkReadyz(ctx, r.nodes[0].MetricsURL)
	if err != nil || code != 200 {
		return fmt.Errorf("server unhealthy after malformed frame attacks: readyz=%d err=%w", code, err)
	}
	if err := r.waitAllSynchronized(ctx, r.nodes, adminTok, len(r.nodes)-1, 15*time.Second); err != nil {
		return fmt.Errorf("group unhealthy after security proofs: %w", err)
	}

	r.logf("sync [6/6 security-d0012]: passed (TLS<1.3, pre-auth, wrong-secret, replay, reflection, MITM, removed-server, >4MiB/malformed all rejected; auth_failures %.0f->%.0f)",
		authFailBefore, authFailAfter)
	return nil
}

func assertAuthRejected(ctx context.Context, addr string, wrongSecret []byte, wantCode string) error {
	tc, ekm, err := dialSyncTLS13(ctx, addr)
	if err != nil {
		return err
	}
	defer func() { _ = tc.Close() }()
	f, err := encodeWireFrame("auth", wireAuth{MAC: computeWireMAC(wrongSecret, ekm, wireRoleClient)})
	if err != nil {
		return err
	}
	if err := writeAllBytes(tc, f); err != nil {
		return err
	}
	_, err = expectWireError(tc, wantCode)
	return err
}

func discoverGroupID(ctx context.Context, addr string, secret []byte) ([]byte, error) {
	tc, ekm, err := dialSyncTLS13(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tc.Close() }()
	if _, err := performWireAuth(tc, ekm, secret); err != nil {
		return nil, err
	}
	inst := make([]byte, 16)
	_, _ = rand.Read(inst)
	// Connect as a waiting peer so the server replies with its hello carrying GroupID.
	hf, err := encodeWireFrame("hello", wireHello{
		ProtocolMin: usync.PreviousProtocolVersion,
		ProtocolMax: usync.ProtocolVersion,
		ServerID:    store.ServerID(0x0d15c00000000001).String(),
		InstanceID:  inst,
		ServerName:  "discover.sync.test",
		TimeMS:      time.Now().UnixMilli(),
		Waiting:     true,
	})
	if err != nil {
		return nil, err
	}
	if err := writeAllBytes(tc, hf); err != nil {
		return nil, err
	}
	env, err := readWireFrame(tc)
	if err != nil {
		return nil, err
	}
	if env.Type != "hello" {
		return nil, fmt.Errorf("discoverGroupID: expected hello, got %q (%s)", env.Type, string(env.Body))
	}
	var srvHello wireHello
	if err := json.Unmarshal(env.Body, &srvHello); err != nil {
		return nil, err
	}
	if len(srvHello.GroupID) != store.GroupIDSize {
		return nil, fmt.Errorf("discoverGroupID: invalid group_id length %d", len(srvHello.GroupID))
	}
	return srvHello.GroupID, nil
}

func writeRotationConfig(cfgDir, currentSecret, prevSecret string) error {
	var b strings.Builder
	b.WriteString("sync:\n")
	fmt.Fprintf(&b, "  group_secret: %q\n", currentSecret)
	if prevSecret != "" {
		fmt.Fprintf(&b, "  group_secret_previous: %q\n", prevSecret)
	}
	tmpPath := filepath.Join(cfgDir, "config.yaml.tmp")
	finalPath := filepath.Join(cfgDir, "config.yaml")
	if err := os.WriteFile(tmpPath, []byte(b.String()), 0o644); err != nil { //nolint:gosec // G306: container user 10001 reads bind-mounted config
		return err
	}
	return os.Rename(tmpPath, finalPath)
}

func dockerOutput(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // G204: test harness invokes docker CLI with controlled arguments
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func (r *runner) refreshNodeAfterRestart(ctx context.Context, node *nodeConfig) error {
	httpsPort, err := r.dockerOut(ctx, "port", node.Container, "2443/tcp")
	if err != nil {
		return err
	}
	dnsPort, err := r.dockerOut(ctx, "port", node.Container, "2053/udp")
	if err != nil {
		return err
	}
	syncPort, err := r.dockerOut(ctx, "port", node.Container, "2054/tcp")
	if err != nil {
		return err
	}
	metricsPort, err := r.dockerOut(ctx, "port", node.Container, "2055/tcp")
	if err != nil {
		return err
	}
	node.HTTPSURL = "https://" + firstLine(httpsPort)
	node.DNSAddr = firstLine(dnsPort)
	node.SyncAddr = firstLine(syncPort)
	node.MetricsURL = "http://" + firstLine(metricsPort)

	ip, err := r.dockerOut(ctx, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", node.Container)
	if err == nil && ip != "" {
		_ = r.proxy.post(ctx, "/control/nodes", map[string]any{
			"nodes": map[string]string{ip: node.Name},
		})
	}
	return nil
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(line)
}

func (r *runner) startFreshNS6(ctx context.Context) (nodeConfig, error) {
	ns6 := r.cfg.NS6
	args := []string{
		"run", "-d", "--pull", "never",
		"--name", ns6.Container,
		"--network", r.cfg.Network,
		"--network-alias", "ns6",
		"--user", "10001:10001",
		"--read-only", "--ipc", "none",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--tmpfs", "/run:rw,noexec,nosuid,nodev,size=16m",
		"--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m",
		"--cpus", "1", "--memory", "256m", "--memory-swap", "256m",
		"--pids-limit", "256", "--ulimit", "nofile=4096:8192",
		"-v", r.cfg.NS6Volume + ":/data",
		"-v", r.cfg.CertDir + ":/cert:ro",
		"-p", "127.0.0.1::2053/udp",
		"-p", "127.0.0.1::2054/tcp",
		"-p", "127.0.0.1::2443/tcp",
		"-p", "127.0.0.1::2055/tcp",
		"-e", "UDNS_SERVER_NAME=ns6.sync.test",
		"-e", "UDNS_DATA_DIR=/data",
		"-e", "UDNS_DNS_LISTEN=:2053",
		"-e", "UDNS_HTTP_LISTEN=",
		"-e", "UDNS_HTTPS_LISTEN=:2443",
		"-e", "UDNS_HTTPS_CERT_FILE=/cert/cert.pem",
		"-e", "UDNS_HTTPS_KEY_FILE=/cert/key.pem",
		"-e", "UDNS_METRICS_LISTEN=:2055",
		"-e", "UDNS_SYNC_LISTEN=:2054",
		"-e", "UDNS_SYNC_ADVERTISE=ns6:2054",
		"-e", "UDNS_SYNC_PEERS=proxy:3001",
		"-e", "UDNS_SYNC_NEW_GROUP=false",
		"-e", "UDNS_SYNC_GROUP_SECRET=" + r.cfg.GroupSecret,
		"-e", "UDNS_DNS_RATE_LIMIT=0",
		"-e", "UDNS_DNS_RATE_LIMIT_NETWORK=0",
		r.cfg.Image, "/udns-server", "serve",
	}
	if err := r.dockerExec(ctx, args...); err != nil {
		return nodeConfig{}, err
	}
	if err := r.refreshNodeAfterRestart(ctx, &ns6); err != nil {
		return nodeConfig{}, err
	}
	return ns6, nil
}
