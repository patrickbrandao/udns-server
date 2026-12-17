package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const rollingZone = "rolling.mvp.test"

type rollingQuerySpec struct {
	qname     string
	qtype     dns.Type
	wantRCode dns.RCode
}

var rollingQueries = []rollingQuerySpec{
	{qname: "www." + rollingZone + ".", qtype: dns.TypeA, wantRCode: dns.RCodeNoError},
	{qname: "v6." + rollingZone + ".", qtype: dns.TypeAAAA, wantRCode: dns.RCodeNoError},
	{qname: "info." + rollingZone + ".", qtype: dns.TypeTXT, wantRCode: dns.RCodeNoError},
	{qname: rollingZone + ".", qtype: dns.TypeSOA, wantRCode: dns.RCodeNoError},
	{qname: "nx." + rollingZone + ".", qtype: dns.TypeA, wantRCode: dns.RCodeNXDomain},
}

type rollingStats struct {
	LogicalQueries int64
	FailedQueries  int64
	Failovers      int64
	APIEdits       int64
	LastEditValue  string
	FirstFailure   string
}

// signInEnsurePermanent signs in using permPass; if that fails and bootstrapPass is set, signs in
// with bootstrapPass and rotates the password to permPass via PUT /api/v1/me/password.
func signInEnsurePermanent(ctx context.Context, client *apiClient, baseURL, user, bootstrapPass, permPass string) (string, error) {
	if cookie, err := client.signIn(ctx, baseURL, user, permPass); err == nil {
		return cookie, nil
	}
	if bootstrapPass == "" {
		return "", fmt.Errorf("signIn %s failed with permanent password", baseURL)
	}
	cookie, err := client.signIn(ctx, baseURL, user, bootstrapPass)
	if err != nil {
		return "", fmt.Errorf("bootstrap signIn %s: %w", baseURL, err)
	}
	code, raw, _, err := client.doJSON(ctx, http.MethodPut, baseURL+"/api/v1/me/password", cookie, "", nil, map[string]string{
		"current_password": bootstrapPass,
		"new_password":     permPass,
	})
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("change bootstrap password on %s: status=%d err=%w body=%s", baseURL, code, err, string(raw))
	}
	return cookie, nil
}

// runRollingSetup provisions a DNSSEC-signed zone on the 3-node group and confirms full mesh sync.
func runRollingSetup(ctx context.Context, cfg clusterConfig, bootstrapPass string, out io.Writer) error {
	if len(cfg.Nodes) < 3 {
		return fmt.Errorf("rolling-setup: need at least 3 nodes, got %d", len(cfg.Nodes))
	}
	client := newAPIClient(15 * time.Second)
	wantPeers := len(cfg.Nodes) - 1

	// Wait until all 3 nodes are ready.
	if _, err := waitClusterReadyAndSync(ctx, client, cfg.Nodes, "", 0, wantPeers, 90*time.Second); err != nil {
		return fmt.Errorf("rolling initial ready: %w", err)
	}

	cookie, err := signInEnsurePermanent(ctx, client, cfg.Nodes[0].HTTPSURL, cfg.AdminUser, bootstrapPass, cfg.AdminPass)
	if err != nil {
		return err
	}
	tok, err := client.createToken(ctx, cfg.Nodes[0].HTTPSURL, cookie, fmt.Sprintf("rolling-setup-%d", time.Now().UnixNano()%1_000_000), "administrator")
	if err != nil {
		return err
	}
	if _, err := waitClusterReadyAndSync(ctx, client, cfg.Nodes, tok, 0, wantPeers, 60*time.Second); err != nil {
		return fmt.Errorf("rolling initial sync: %w", err)
	}

	// Create zone rolling.mvp.test.
	code, raw, _, err := client.doJSON(ctx, http.MethodPost, cfg.Nodes[0].HTTPSURL+"/api/v1/zones", "", tok, nil, map[string]any{
		"names":       []string{rollingZone},
		"nameservers": []string{"ru1.mvp.test.", "ru2.mvp.test.", "ru3.mvp.test."},
		"contact":     "hostmaster.mvp.test.",
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create rolling zone: status=%d err=%w body=%s", code, err, string(raw))
	}

	// Populate records via batch.
	batchURL := cfg.Nodes[0].HTTPSURL + "/api/v1/zones/" + rollingZone + "/batches"
	code, raw, _, err = client.doJSON(ctx, http.MethodPost, batchURL, "", tok, nil, map[string]any{
		"changes": []map[string]any{
			{"op": "put", "name": "www", "type": "A", "ttl": 60, "records": []string{"192.0.2.10"}, "version": nil},
			{"op": "put", "name": "v6", "type": "AAAA", "ttl": 60, "records": []string{"2001:db8::10"}, "version": nil},
			{"op": "put", "name": "info", "type": "TXT", "ttl": 60, "records": []string{`"rolling-upgrade-active"`}, "version": nil},
			{"op": "put", "name": "roll-edit", "type": "TXT", "ttl": 60, "records": []string{`"rolling-seq=0"`}, "version": nil},
		},
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("populate rolling records: status=%d err=%w body=%s", code, err, string(raw))
	}

	// Enable DNSSEC (NSEC3).
	dnssecURL := cfg.Nodes[0].HTTPSURL + "/api/v1/zones/" + rollingZone + "/dnssec"
	code, raw, hdr, err := client.doJSON(ctx, http.MethodGet, dnssecURL, "", tok, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("get rolling dnssec: status=%d err=%w body=%s", code, err, string(raw))
	}
	etag := hdr.Get("ETag")
	code, raw, _, err = client.doJSON(ctx, http.MethodPost, dnssecURL+"/enable", "", tok, map[string]string{"If-Match": etag}, map[string]string{
		"denial": "nsec3",
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("enable rolling dnssec: status=%d err=%w body=%s", code, err, string(raw))
	}

	// Wait until all 3 nodes are signed and synchronized.
	waitDur, err := waitClusterReadyAndSync(ctx, client, cfg.Nodes, tok, 1, wantPeers, 90*time.Second)
	if err != nil {
		return fmt.Errorf("rolling wait signed/sync: %w", err)
	}

	// Confirm every node answers DNSSEC-signed queries for rolling.mvp.test.
	for _, n := range cfg.Nodes {
		msg, derr := queryDNSOnce(ctx, n.DNSAddr, "www."+rollingZone+".", dns.TypeA, 2*time.Second)
		if derr != nil || !msg.Header.Authoritative || msg.Header.RCode != dns.RCodeNoError || !hasRRSIG(&msg) {
			return fmt.Errorf("rolling setup DNS check failed on %s: err=%w aa=%v rcode=%v rrsig=%v",
				n.Name, derr, msg.Header.Authoritative, msg.Header.RCode, hasRRSIG(&msg))
		}
	}

	_, _ = fmt.Fprintf(out, "mvp [rolling setup]: %d nodes synchronized with signed zone %s in %s\n",
		len(cfg.Nodes), rollingZone, waitDur.Round(time.Millisecond))
	return nil
}

// runRollingWait waits until targetNode returns /readyz == 200 and the entire 3-node cluster is
// back in synchronized state with DNSSEC signed and zero pending batches.
func runRollingWait(ctx context.Context, cfg clusterConfig, targetNode string, out io.Writer) error {
	client := newAPIClient(15 * time.Second)
	wantPeers := len(cfg.Nodes) - 1

	// Sign in via any currently healthy node to mint a check token.
	var tok string
	deadline := time.Now().Add(60 * time.Second)
	for tok == "" {
		for _, n := range cfg.Nodes {
			if cookie, err := client.signIn(ctx, n.HTTPSURL, cfg.AdminUser, cfg.AdminPass); err == nil {
				if t, terr := client.createToken(ctx, n.HTTPSURL, cookie, fmt.Sprintf("rolling-wait-%s-%d", targetNode, time.Now().UnixNano()%1_000_000), "administrator"); terr == nil {
					tok = t
					break
				}
			}
		}
		if tok != "" {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("rolling-wait %s: could not obtain admin token from any node", targetNode)
		}
		time.Sleep(200 * time.Millisecond)
	}

	dur, err := waitClusterReadyAndSync(ctx, client, cfg.Nodes, tok, 1, wantPeers, 90*time.Second)
	if err != nil {
		return fmt.Errorf("rolling-wait after %s restart: %w", targetNode, err)
	}
	_, _ = fmt.Fprintf(out, "mvp [rolling %s]: recovered (/readyz=200, signed, synchronized with %d peers) in %s\n",
		targetNode, wantPeers, dur.Round(time.Millisecond))
	return nil
}

// queryGroupWithFailover executes one logical DNS query (DO=1) across the cluster's IPs with
// automatic failover on timeout, connection error, SERVFAIL, or missing RRSIG.
func queryGroupWithFailover(ctx context.Context, nodes []nodeInfo, startIdx int, q rollingQuerySpec, perTryTimeout time.Duration) (failovers int, err error) {
	var lastErr error
	for attempt := range len(nodes) {
		n := nodes[(startIdx+attempt)%len(nodes)]
		msg, qerr := queryDNSOnce(ctx, n.DNSAddr, q.qname, q.qtype, perTryTimeout)
		if qerr == nil && msg.Header.Response && msg.Header.Authoritative && msg.Header.RCode == q.wantRCode && hasRRSIG(&msg) {
			return attempt, nil
		}
		if qerr != nil {
			lastErr = fmt.Errorf("%s: %w", n.Name, qerr)
		} else {
			lastErr = fmt.Errorf("%s: aa=%v rcode=%v rrsig=%v", n.Name, msg.Header.Authoritative, msg.Header.RCode, hasRRSIG(&msg))
		}
	}
	return len(nodes), fmt.Errorf("all %d servers failed for %s: %w", len(nodes), q.qname, lastErr)
}

func evalRollingResult(st rollingStats, minQueries int64) error {
	var failures []string
	if st.LogicalQueries < minQueries {
		failures = append(failures, fmt.Sprintf("logical_queries=%d < min %d", st.LogicalQueries, minQueries))
	}
	if st.FailedQueries > 0 {
		failures = append(failures, fmt.Sprintf("failed_queries=%d (want 0; first=%s)", st.FailedQueries, st.FirstFailure))
	}
	if st.Failovers == 0 {
		failures = append(failures, "failovers=0 (expected failover activity during node restarts)")
	}
	if st.APIEdits == 0 {
		failures = append(failures, "api_edits=0 (expected periodic API writes during rolling upgrade)")
	}
	if len(failures) > 0 {
		return fmt.Errorf("rolling upgrade verification failed: %s", strings.Join(failures, "; "))
	}
	return nil
}

// runRollingClient runs continuous DNS failover queries and periodic API edits until ctx is canceled
// (SIGTERM), then verifies zero failed DNS queries and exact post-upgrade convergence on all 3 nodes.
// When readyFile is non-empty, it is written once the workload workers are actively sending DNS queries.
func runRollingClient(ctx context.Context, cfg clusterConfig, readyFile string, out io.Writer) error {
	client := newAPIClient(5 * time.Second)
	cookie, err := client.signIn(ctx, cfg.Nodes[0].HTTPSURL, cfg.AdminUser, cfg.AdminPass)
	if err != nil {
		return fmt.Errorf("rolling-client sign-in: %w", err)
	}
	tok, err := client.createToken(ctx, cfg.Nodes[0].HTTPSURL, cookie, fmt.Sprintf("rolling-client-%d", time.Now().UnixNano()%1_000_000), "administrator")
	if err != nil {
		return err
	}
	wantPeers := len(cfg.Nodes) - 1
	if _, err := waitClusterReadyAndSync(ctx, client, cfg.Nodes, tok, 1, wantPeers, 30*time.Second); err != nil {
		return fmt.Errorf("rolling-client pre-check: %w", err)
	}

	workCtx, cancelWork := context.WithCancel(ctx)
	defer cancelWork()

	var (
		logicalQueries atomic.Int64
		failedQueries  atomic.Int64
		failovers      atomic.Int64
		apiEdits       atomic.Int64
		firstFailMu    sync.Mutex
		firstFailMsg   string
		lastEditMu     sync.Mutex
		lastEditVal    string
		wg             sync.WaitGroup
	)

	// 4 continuous DNS failover workers (~200 logical queries/sec across the group).
	for w := range 4 {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ticker := time.NewTicker(20 * time.Millisecond)
			defer ticker.Stop()
			seq := workerID * 13
			for {
				select {
				case <-workCtx.Done():
					return
				case <-ticker.C:
				}
				seq++
				q := rollingQueries[seq%len(rollingQueries)]
				fo, qerr := queryGroupWithFailover(workCtx, cfg.Nodes, seq, q, 250*time.Millisecond)
				if workCtx.Err() != nil {
					return
				}
				logicalQueries.Add(1)
				if fo > 0 {
					failovers.Add(int64(fo))
				}
				if qerr != nil {
					failedQueries.Add(1)
					firstFailMu.Lock()
					if firstFailMsg == "" {
						firstFailMsg = qerr.Error()
					}
					firstFailMu.Unlock()
				}
			}
		}(w)
	}

	// 1 periodic API writer updating roll-edit.rolling.mvp.test every 400ms across healthy nodes.
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(400 * time.Millisecond)
		defer ticker.Stop()
		seq := 0
		for {
			select {
			case <-workCtx.Done():
				return
			case <-ticker.C:
			}
			if workCtx.Err() != nil {
				return
			}
			seq++
			val := fmt.Sprintf(`"rolling-seq=%d"`, seq)
			// Try healthy nodes in round-robin order so restarting one node never blocks edits.
			for attempt := range len(cfg.Nodes) {
				if workCtx.Err() != nil {
					return
				}
				n := cfg.Nodes[(seq+attempt)%len(cfg.Nodes)]
				u := n.HTTPSURL + "/api/v1/zones/" + rollingZone + "/rrsets/roll-edit/TXT"
				code, _, hdr, gerr := client.doJSON(workCtx, http.MethodGet, u, "", tok, nil, nil)
				if gerr != nil || code != http.StatusOK {
					continue
				}
				if workCtx.Err() != nil {
					return
				}
				etag := hdr.Get("ETag")
				// Once PUT starts, detach workCtx cancellation with a bounded timeout so an
				// in-flight write that commits on the server always finishes and updates lastEditVal.
				putCtx, cancelPut := context.WithTimeout(context.WithoutCancel(workCtx), 5*time.Second)
				code, _, _, perr := client.doJSON(putCtx, http.MethodPut, u, "", tok, map[string]string{"If-Match": etag}, map[string]any{
					"ttl":     60,
					"records": []string{val},
				})
				cancelPut()
				if perr == nil && code == http.StatusOK {
					apiEdits.Add(1)
					lastEditMu.Lock()
					lastEditVal = val
					lastEditMu.Unlock()
					break
				}
			}
		}
	}()

	if readyFile != "" {
		readyTicker := time.NewTicker(10 * time.Millisecond)
		for logicalQueries.Load() < 4 {
			select {
			case <-workCtx.Done():
				readyTicker.Stop()
				goto waitStop
			case <-readyTicker.C:
			}
		}
		readyTicker.Stop()
		if err := os.WriteFile(readyFile, []byte("ready\n"), 0o600); err != nil {
			cancelWork()
			wg.Wait()
			return fmt.Errorf("rolling-client write ready file %s: %w", readyFile, err)
		}
	}

waitStop:
	<-ctx.Done()
	cancelWork()
	wg.Wait()

	// Final verification runs with an uncanceled derived context after SIGTERM stopped the workload loops.
	verifyCtx, cancelVerify := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
	defer cancelVerify()

	stats := rollingStats{
		LogicalQueries: logicalQueries.Load(),
		FailedQueries:  failedQueries.Load(),
		Failovers:      failovers.Load(),
		APIEdits:       apiEdits.Load(),
		LastEditValue:  lastEditVal,
		FirstFailure:   firstFailMsg,
	}

	_, _ = fmt.Fprintf(out, "mvp [rolling client]: logical_queries=%d failed_queries=%d failovers=%d api_edits=%d last_edit=%s\n",
		stats.LogicalQueries, stats.FailedQueries, stats.Failovers, stats.APIEdits, stats.LastEditValue)

	if err := evalRollingResult(stats, 200); err != nil {
		return err
	}

	// Wait for final sync convergence across all 3 nodes and verify exact content via API + DNSSEC.
	if _, err := waitClusterReadyAndSync(verifyCtx, client, cfg.Nodes, tok, 1, wantPeers, 30*time.Second); err != nil {
		return fmt.Errorf("rolling final sync: %w", err)
	}
	if stats.LastEditValue == "" {
		return errors.New("rolling final verify: no API edit recorded")
	}

	fqdn := "roll-edit." + rollingZone + "."
	if _, _, ok := waitPeersObserveTXT(verifyCtx, cfg.Nodes, fqdn, stats.LastEditValue, time.Now(), 15*time.Second); !ok {
		return fmt.Errorf("rolling final verify: nodes did not converge on DNS TXT %s = %s", fqdn, stats.LastEditValue)
	}
	for _, n := range cfg.Nodes {
		u := n.HTTPSURL + "/api/v1/zones/" + rollingZone + "/rrsets/roll-edit/TXT"
		code, body, _, err := client.doJSON(verifyCtx, http.MethodGet, u, "", tok, nil, nil)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("rolling final API verify on %s: status=%d err=%w", n.Name, code, err)
		}
		var got struct {
			Records []string `json:"records"`
		}
		if err := json.Unmarshal(body, &got); err != nil || !slices.Contains(got.Records, stats.LastEditValue) {
			return fmt.Errorf("rolling final API mismatch on %s: got=%v want=%s", n.Name, got.Records, stats.LastEditValue)
		}
	}

	_, _ = fmt.Fprintf(out, "mvp [rolling converge]: all %d nodes converged identically on %s=%s (0 DNS queries lost)\n",
		len(cfg.Nodes), fqdn, stats.LastEditValue)
	return nil
}
