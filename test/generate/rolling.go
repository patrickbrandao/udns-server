package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	rollRevZone = "113.0.203.in-addr.arpa"
	rollFwdZone = "roll.example"
)

type rollingOpts struct {
	newURL     string
	oldURL     string
	newDNS     string
	oldDNS     string
	newMetrics string
	oldMetrics string
	caPath     string
	bootPass   string
	permPass   string
	statePath  string
	logDir     string
}

// runRollingBefore proves real v0.18.0 (proto v4) <-> v0.17.0 (proto v3) P2P compatibility:
//  1. Initial synchronization succeeds cleanly between v4 and v3 peers;
//  2. Creating a v4 KindGenerateRule (linked_pair: true) on roll-new triggers incompatible_version
//     warning on roll-new while withholding the v4 item from roll-old (v3);
//  3. Anti-HOL proof: normal RRset written AFTER the v4 KindGenerateRule STILL replicates to
//     roll-old (v0.17.0) with 0 invalid_batches, and edits from roll-old replicate back to roll-new.
func runRollingBefore(ctx context.Context, opts rollingOpts, out io.Writer) error {
	hc, err := newHTTPClient(opts.caPath, 20*time.Second)
	if err != nil {
		return err
	}
	nsNew := &restClient{base: opts.newURL, http: hc}
	nsOld := &restClient{base: opts.oldURL, http: hc}

	cookie, err := nsNew.signInPermanent(ctx, "admin", opts.bootPass, opts.permPass)
	if err != nil {
		return fmt.Errorf("roll-new sign-in: %w", err)
	}
	tok, err := nsNew.createAdminToken(ctx, cookie, "roll-v4-admin")
	if err != nil {
		return fmt.Errorf("roll-new token: %w", err)
	}
	if err := waitSynchronized(ctx, []*restClient{nsNew, nsOld}, tok, 1, 25*time.Second); err != nil {
		return fmt.Errorf("v0.17.0 <-> v0.18.0 initial sync: %w", err)
	}

	// Create zones and a pre-v4 baseline record, confirming initial replication to v0.17.0.
	for _, z := range []string{rollRevZone, rollFwdZone} {
		if err := nsNew.createZone(ctx, tok, z, []string{"roll-new.generate.test.", "roll-old.generate.test."}); err != nil {
			return err
		}
	}
	if _, err := nsNew.putRRset(ctx, tok, rollFwdZone, "base", "A", 300, []string{"203.0.113.1"}, false); err != nil {
		return err
	}
	if err := waitDNSAnswer(ctx, opts.oldDNS, "base."+rollFwdZone+".", dns.TypeA, "203.0.113.1", 15*time.Second); err != nil {
		return fmt.Errorf("roll-old v0.17.0 did not receive baseline RRset: %w", err)
	}

	// Write a v4 KindGenerateRule (linked_pair: true) on roll-new FIRST.
	code, raw, _, err := nsNew.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+rollRevZone+"/generate", "", tok, "", "", map[string]any{
		"directive":   "$GENERATE 10-50 $ 3600 IN PTR rhost-$." + rollFwdZone + ".",
		"linked_pair": true,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("roll-new create v4 $GENERATE rule: status=%d err=%w body=%s", code, err, raw)
	}
	if err := waitDNSAnswer(ctx, opts.newDNS, "rhost-25."+rollFwdZone+".", dns.TypeA, "203.0.113.25", 10*time.Second); err != nil {
		return fmt.Errorf("roll-new paired A not active: %w", err)
	}

	// Wait for roll-new to report incompatible_version warning for the v3 peer.
	if err := waitSyncWarning(ctx, nsNew, tok, "incompatible_version", 15*time.Second); err != nil {
		return fmt.Errorf("roll-new did not emit incompatible_version for v0.17.0 peer: %w", err)
	}

	// Anti-HOL proof: write a normal v2 RRset AFTER the withheld v4 KindGenerateRule -> roll-old MUST receive it!
	if _, err := nsNew.putRRset(ctx, tok, rollFwdZone, "after-v4", "A", 300, []string{"203.0.113.99"}, false); err != nil {
		return err
	}
	if err := waitDNSAnswer(ctx, opts.oldDNS, "after-v4."+rollFwdZone+".", dns.TypeA, "203.0.113.99", 15*time.Second); err != nil {
		return fmt.Errorf("anti-HOL failed: roll-old v0.17.0 did not receive after-v4 behind held v4 rule: %w", err)
	}

	// Reverse direction: write on roll-old (v0.17.0) -> replicates cleanly to roll-new (v0.18.0).
	if _, err := nsOld.putRRset(ctx, tok, rollFwdZone, "from-v17", "A", 300, []string{"203.0.113.17"}, false); err != nil {
		return fmt.Errorf("roll-old v0.17.0 PUT from-v17: %w", err)
	}
	if err := waitDNSAnswer(ctx, opts.newDNS, "from-v17."+rollFwdZone+".", dns.TypeA, "203.0.113.17", 15*time.Second); err != nil {
		return fmt.Errorf("v0.17.0 -> v0.18.0 reverse sync failed: %w", err)
	}

	// Confirm 0 invalid_batches on BOTH nodes!
	for _, pair := range []struct {
		name string
		url  string
	}{{"roll-new", opts.newMetrics}, {"roll-old-v0.17.0", opts.oldMetrics}} {
		m, err := fetchMetricsText(ctx, pair.url)
		if err != nil {
			return err
		}
		if inv := parseMetricCounter(m, "udns_sync_invalid_batches_total"); inv != 0 {
			return fmt.Errorf("%s reported udns_sync_invalid_batches_total=%.0f, want 0", pair.name, inv)
		}
	}

	st := &suiteState{
		RollStateAdminTk: tok,
		Canaries: map[string]string{
			"roll_boot_pass":   opts.bootPass,
			"roll_perm_pass":   opts.permPass,
			"roll_admin_token": tok,
		},
	}
	if err := saveState(opts.statePath, st); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, "generate [6b/6 rolling-v3-v4-before]: passed (v0.18.0 v4 <-> v0.17.0 v3 synced; incompatible_version emitted for withheld $GENERATE; anti-HOL v2 RRset & reverse v0.17.0->v0.18.0 sync verified with 0 invalid_batches)")
	return nil
}

// runRollingAfter verifies 100% v4 convergence after roll-old is upgraded in place from v0.17.0
// to v0.18.0 on the SAME data volume: incompatible_version clears, synchronized with 0 pending,
// and roll-old serves BOTH the replicated $GENERATE PTR and paired A synthesis!
func runRollingAfter(ctx context.Context, opts rollingOpts, out io.Writer) error {
	st, err := loadState(opts.statePath)
	if err != nil {
		return err
	}
	tok := st.RollStateAdminTk
	hc, err := newHTTPClient(opts.caPath, 20*time.Second)
	if err != nil {
		return err
	}
	nsNew := &restClient{base: opts.newURL, http: hc}
	nsOld := &restClient{base: opts.oldURL, http: hc}

	if err := waitSynchronized(ctx, []*restClient{nsNew, nsOld}, tok, 1, 25*time.Second); err != nil {
		return fmt.Errorf("post-upgrade v4 sync: %w", err)
	}
	// incompatible_version warning MUST clear on both peers!
	for _, cl := range []*restClient{nsNew, nsOld} {
		if err := waitSyncWarningCleared(ctx, cl, tok, "incompatible_version", 15*time.Second); err != nil {
			return fmt.Errorf("post-upgrade %s still has incompatible_version: %w", cl.base, err)
		}
	}

	// Upgraded roll-old MUST serve both the replicated $GENERATE PTR and its paired forward A!
	if err := waitDNSAnswer(ctx, opts.oldDNS, "25."+rollRevZone+".", dns.TypePTR, "rhost-25."+rollFwdZone+".", 15*time.Second); err != nil {
		return fmt.Errorf("upgraded roll-old missing synthesized PTR: %w", err)
	}
	if err := waitDNSAnswer(ctx, opts.oldDNS, "rhost-25."+rollFwdZone+".", dns.TypeA, "203.0.113.25", 15*time.Second); err != nil {
		return fmt.Errorf("upgraded roll-old missing paired forward A: %w", err)
	}

	// Bidirectional v4 write from upgraded roll-old -> roll-new!
	code, raw, _, err := nsOld.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+rollFwdZone+"/generate", "", tok, "", "", map[string]any{
		"directive": "$GENERATE 1-10 upg-$ 300 IN TXT \"from-upgraded-v4\"",
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("upgraded roll-old create v4 $GENERATE: status=%d err=%w body=%s", code, err, raw)
	}
	if err := waitDNSAnswer(ctx, opts.newDNS, "upg-5."+rollFwdZone+".", dns.TypeTXT, `"from-upgraded-v4"`, 15*time.Second); err != nil {
		return fmt.Errorf("roll-new did not receive v4 $GENERATE from upgraded roll-old: %w", err)
	}

	// Confirm 0 invalid_batches after full upgrade.
	for _, pair := range []struct {
		name string
		url  string
	}{{"roll-new", opts.newMetrics}, {"roll-old-v0.18.0", opts.oldMetrics}} {
		m, err := fetchMetricsText(ctx, pair.url)
		if err != nil {
			return err
		}
		if inv := parseMetricCounter(m, "udns_sync_invalid_batches_total"); inv != 0 {
			return fmt.Errorf("%s reported udns_sync_invalid_batches_total=%.0f after upgrade, want 0", pair.name, inv)
		}
	}

	if opts.logDir != "" {
		if err := exportAuditAndAccessLogs(ctx, nsNew, tok, "roll-new", opts.logDir); err != nil {
			return err
		}
		if err := exportAuditAndAccessLogs(ctx, nsOld, tok, "roll-old", opts.logDir); err != nil {
			return err
		}
	}

	_, _ = fmt.Fprintln(out, "generate [6c/6 rolling-v3-v4-after]: passed (in-place v0.17.0->v0.18.0 volume upgrade converged 100% on v4, incompatible_version cleared, bidirectional $GENERATE + linked_pair verified with 0 invalid_batches)")
	return nil
}

func waitSyncWarning(ctx context.Context, cl *restClient, tok, code string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := cl.getSyncStatus(ctx, tok)
		if err == nil {
			for _, w := range st.Warnings {
				if w.Code == code {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("timed out waiting for sync warning %q on %s", code, cl.base)
}

func waitSyncWarningCleared(ctx context.Context, cl *restClient, tok, code string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := cl.getSyncStatus(ctx, tok)
		if err == nil {
			found := false
			for _, w := range st.Warnings {
				if w.Code == code {
					found = true
					break
				}
			}
			if !found {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("sync warning %q did not clear on %s", code, cl.base)
}
