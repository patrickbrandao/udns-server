package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const rollCertZone = "rollv5.zctest"

type rollingConfig struct {
	NewURL     string `json:"new_url"`
	OldURL     string `json:"old_url"`
	NewDNS     string `json:"new_dns"`
	OldDNS     string `json:"old_dns"`
	NewMetrics string `json:"new_metrics"`
	OldMetrics string `json:"old_metrics"`
	CAPath     string `json:"ca_path"`
	CAKeyPath  string `json:"ca_key_path"`
	BootPass   string `json:"boot_pass"`
	PermPass   string `json:"perm_pass"`
	StatePath  string `json:"state_path"`
	ExportDir  string `json:"export_dir,omitempty"`
}

// runRollingBefore proves real v0.20.0 (proto v5) <-> tmsoftbrasil/udns-server:0.19.1 (proto v4)
// P2P compatibility:
//  1. Initial synchronization succeeds cleanly between v5 and v4 peers;
//  2. Creating a v5 managed PQC key + zone certificate on roll-new triggers incompatible_version
//     warning while withholding v5 items from roll-old (v4);
//  3. Anti-HOL proof: normal RRset written AFTER the v5 items STILL replicates cleanly to roll-old
//     (v0.19.1) with 0 invalid_batches, and writes from roll-old replicate back to roll-new.
func runRollingBefore(ctx context.Context, cfg rollingConfig, out io.Writer) error {
	hc, err := newHTTPClient(cfg.CAPath, 20*time.Second)
	if err != nil {
		return err
	}
	plainHC := &http.Client{Timeout: 10 * time.Second}
	nsNew := &restClient{base: cfg.NewURL, http: hc}
	nsOld := &restClient{base: cfg.OldURL, http: hc}

	cookie, err := nsNew.signInPermanent(ctx, "admin", cfg.BootPass, cfg.PermPass)
	if err != nil {
		return fmt.Errorf("roll-new sign-in: %w", err)
	}
	tok, err := nsNew.createToken(ctx, cookie, map[string]any{
		"name": "roll-v5-admin", "role": "administrator", "zones": nil, "acme_only": false, "acme_name": nil, "expires_at": nil,
	})
	if err != nil {
		return err
	}

	if err := waitPairSynced(ctx, []*restClient{nsNew, nsOld}, tok, 25*time.Second); err != nil {
		return fmt.Errorf("v0.19.1 (v4) <-> current (v5) initial sync: %w", err)
	}
	if err := nsNew.createZone(ctx, tok, rollCertZone, []string{"roll-new.zctest.", "roll-old.zctest."}, false); err != nil {
		return err
	}
	if err := nsNew.putRRset(ctx, tok, rollCertZone, "base", "TXT", 60, []string{`"pre-v5"`}, nil); err != nil {
		return err
	}
	if err := waitTXTAnswer(ctx, cfg.OldDNS, "base."+rollCertZone+".", "pre-v5", 15*time.Second); err != nil {
		return fmt.Errorf("roll-old v0.19.1 did not receive baseline TXT: %w", err)
	}

	// Write v5 items (PQC managed key + manual zone certificate) on roll-new.
	c, r, _, err := nsNew.doReq(ctx, http.MethodPost, "/api/v1/zones/"+rollCertZone+"/keys", "", tok, nil, map[string]any{
		"key_id": "roll-pqc", "algorithm": "ml-dsa-65", "usage": "tls",
	})
	if err != nil || c != http.StatusCreated {
		return fmt.Errorf("roll-new create v5 PQC key: status=%d err=%w body=%s", c, err, r)
	}
	rollCertPEM, rollKeyPEM, err := makeSignedPairWithCA(cfg.CAPath, cfg.CAKeyPath, []string{rollCertZone, "*." + rollCertZone}, 365*24*time.Hour)
	if err != nil {
		return err
	}
	c, r, _, err = nsNew.doReq(ctx, http.MethodPut, "/api/v1/zones/"+rollCertZone+"/certificate/upload", "", tok, nil, map[string]any{
		"cert_pem": rollCertPEM, "private_key_pem": rollKeyPEM, "key_id": "roll-cert-key",
	})
	if err != nil || c != http.StatusOK {
		return fmt.Errorf("roll-new upload v5 cert: status=%d err=%w body=%s", c, err, r)
	}

	// Confirm roll-new surfaces incompatible_version warning for the v4 peer.
	if err := waitSyncWarningState(ctx, nsNew, tok, "incompatible_version", true, 15*time.Second); err != nil {
		return fmt.Errorf("roll-new missing incompatible_version warning for v0.19.1 peer: %w", err)
	}

	// Anti-HOL proof: normal RRset written AFTER withheld v5 items MUST still reach roll-old (v0.19.1)!
	if err := nsNew.putRRset(ctx, tok, rollCertZone, "after-v5", "TXT", 60, []string{`"anti-hol-ok"`}, nil); err != nil {
		return err
	}
	if err := waitTXTAnswer(ctx, cfg.OldDNS, "after-v5."+rollCertZone+".", "anti-hol-ok", 15*time.Second); err != nil {
		return fmt.Errorf("anti-HOL failed: v0.19.1 peer did not receive after-v5 behind held v5 cert: %w", err)
	}

	// Reverse direction: write on roll-old (v0.19.1) -> replicates cleanly to roll-new (v5)!
	if err := nsOld.putRRset(ctx, tok, rollCertZone, "from-v191", "TXT", 60, []string{`"hello-v5"`}, nil); err != nil {
		return fmt.Errorf("roll-old v0.19.1 PUT from-v191: %w", err)
	}
	if err := waitTXTAnswer(ctx, cfg.NewDNS, "from-v191."+rollCertZone+".", "hello-v5", 15*time.Second); err != nil {
		return fmt.Errorf("v0.19.1 -> v5 reverse sync failed: %w", err)
	}

	// Confirm 0 invalid_batches on BOTH nodes!
	for _, pair := range []struct{ name, url string }{{"roll-new", cfg.NewMetrics}, {"roll-old-v0.19.1", cfg.OldMetrics}} {
		m, merr := fetchMetricsText(ctx, plainHC, pair.url)
		if merr != nil {
			return merr
		}
		if inv := parseMetricCounter(m, "udns_sync_invalid_batches_total"); inv != 0 {
			return fmt.Errorf("%s reported udns_sync_invalid_batches_total=%.0f, want 0", pair.name, inv)
		}
	}

	st, _ := loadState(cfg.StatePath)
	if st == nil {
		st = &suiteState{Canaries: make(map[string]string)}
	}
	st.RollTok = tok
	st.Canaries["roll_boot_pass"] = cfg.BootPass
	st.Canaries["roll_perm_pass"] = cfg.PermPass
	st.Canaries["roll_admin_tok"] = tok
	st.Canaries["roll_cert_key"] = rollKeyPEM
	if err := saveState(cfg.StatePath, st); err != nil {
		return err
	}

	_, _ = fmt.Fprintln(out, "zonecerts [3b/7 rolling-v4-v5-before]: passed (v5 <-> v0.19.1 v4 synced; incompatible_version emitted for withheld v5 cert/PQC key; anti-HOL TXT & reverse v0.19.1->v5 sync verified with 0 invalid_batches)")
	return nil
}

// runRollingAfter proves 100% v5 convergence after roll-old is upgraded in place from v0.19.1
// to the current v5 binary on the SAME volume: incompatible_version clears, and upgraded roll-old
// serves BOTH the replicated PQC managed key AND the full zone certificate bundle + private key!
func runRollingAfter(ctx context.Context, cfg rollingConfig, out io.Writer) error {
	st, err := loadState(cfg.StatePath)
	if err != nil {
		return err
	}
	tok := st.RollTok
	hc, err := newHTTPClient(cfg.CAPath, 20*time.Second)
	if err != nil {
		return err
	}
	plainHC := &http.Client{Timeout: 10 * time.Second}
	nsNew := &restClient{base: cfg.NewURL, http: hc}
	nsOld := &restClient{base: cfg.OldURL, http: hc}

	if err := waitPairSynced(ctx, []*restClient{nsNew, nsOld}, tok, 25*time.Second); err != nil {
		return fmt.Errorf("post-upgrade v5 sync: %w", err)
	}
	for _, cl := range []*restClient{nsNew, nsOld} {
		if err := waitSyncWarningState(ctx, cl, tok, "incompatible_version", false, 15*time.Second); err != nil {
			return fmt.Errorf("post-upgrade %s still has incompatible_version: %w", cl.base, err)
		}
	}

	// Upgraded roll-old MUST immediately serve the replicated PQC key and zone certificate bundle + private key!
	c, r, _, err := nsOld.doReq(ctx, http.MethodGet, "/api/v1/zones/"+rollCertZone+"/keys/roll-pqc", "", tok, nil, nil)
	if err != nil || c != http.StatusOK || !strings.Contains(string(r), "ml-dsa-65") {
		return fmt.Errorf("upgraded roll-old missing replicated v5 PQC key: status=%d err=%w body=%s", c, err, r)
	}
	c, bunRaw, _, err := nsOld.doReq(ctx, http.MethodGet, "/api/v1/zones/"+rollCertZone+"/certificate/bundle", "", tok, nil, nil)
	if err != nil || c != http.StatusOK || !strings.Contains(string(bunRaw), "BEGIN PRIVATE KEY") {
		return fmt.Errorf("upgraded roll-old missing replicated v5 cert bundle: status=%d err=%w body=%s", c, err, bunRaw)
	}
	var bun struct {
		PrivateKey  string `json:"private_key"`
		Certificate string `json:"certificate"`
	}
	_ = json.Unmarshal(bunRaw, &bun)
	if err := assertCertMatchesPrivateKey(bun.Certificate, bun.PrivateKey); err != nil {
		return fmt.Errorf("upgraded roll-old replicated cert/key mismatch: %w", err)
	}

	for _, pair := range []struct {
		name, url string
		cl        *restClient
	}{
		{"rollnew", cfg.NewMetrics, nsNew},
		{"rollold", cfg.OldMetrics, nsOld},
	} {
		m, merr := fetchMetricsText(ctx, plainHC, pair.url)
		if merr != nil {
			return merr
		}
		if inv := parseMetricCounter(m, "udns_sync_invalid_batches_total"); inv != 0 {
			return fmt.Errorf("%s reported udns_sync_invalid_batches_total=%.0f after upgrade, want 0", pair.name, inv)
		}
		if cfg.ExportDir != "" {
			if err := os.MkdirAll(cfg.ExportDir, 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(cfg.ExportDir, "metrics-"+pair.name+".txt"), []byte(m), 0o600); err != nil {
				return err
			}
			for _, ep := range []struct {
				file, path string
			}{
				{"audit-" + pair.name + ".json", "/api/v1/audit?limit=1000"},
				{"access-" + pair.name + ".json", "/api/v1/access-log?limit=1000"},
				{"history-" + rollCertZone + "-" + pair.name + ".json", "/api/v1/zones/" + rollCertZone + "/history?limit=1000"},
			} {
				code, raw, _, gerr := pair.cl.doReq(ctx, http.MethodGet, ep.path, "", tok, nil, nil)
				if gerr != nil || code != http.StatusOK {
					return fmt.Errorf("%s export %s: status=%d err=%w body=%s", pair.name, ep.path, code, gerr, raw)
				}
				if err := os.WriteFile(filepath.Join(cfg.ExportDir, ep.file), raw, 0o600); err != nil {
					return err
				}
			}
		}
	}

	_, _ = fmt.Fprintln(out, "zonecerts [3c/7 rolling-v4-v5-after]: passed (in-place v0.19.1->v5 volume upgrade converged 100%, incompatible_version cleared, upgraded roll-old serves replicated PQC key + cert bundle/privkey with 0 invalid_batches)")
	return nil
}

func waitPairSynced(ctx context.Context, nodes []*restClient, tok string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		okAll := true
		for i, cl := range nodes {
			c, raw, _, err := cl.doReq(ctx, http.MethodGet, "/api/v1/status", "", tok, nil, nil)
			if err != nil || c != http.StatusOK {
				okAll = false
				last = fmt.Sprintf("node%d status=%d err=%v", i, c, err)
				break
			}
			var st struct {
				State          string `json:"state"`
				PeersConnected int    `json:"peers_connected"`
				PendingBatches int    `json:"pending_batches"`
			}
			_ = json.Unmarshal(raw, &st)
			if st.State != "synchronized" || st.PeersConnected < 1 || st.PendingBatches != 0 {
				okAll = false
				last = fmt.Sprintf("node%d state=%s conn=%d pending=%d", i, st.State, st.PeersConnected, st.PendingBatches)
				break
			}
		}
		if okAll {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("pair did not synchronize: %s", last)
}

func waitSyncWarningState(ctx context.Context, cl *restClient, tok, code string, wantPresent bool, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, raw, _, err := cl.doReq(ctx, http.MethodGet, "/api/v1/status", "", tok, nil, nil)
		if err == nil && c == http.StatusOK {
			var st struct {
				Warnings []struct {
					Code string `json:"code"`
				} `json:"warnings"`
			}
			_ = json.Unmarshal(raw, &st)
			found := false
			for _, w := range st.Warnings {
				if w.Code == code {
					found = true
					break
				}
			}
			if found == wantPresent {
				return nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("sync warning %q wantPresent=%t timed out on %s", code, wantPresent, cl.base)
}

func waitTXTAnswer(ctx context.Context, dnsAddr, fqdn, wantVal string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		vals, _, err := queryTXTWireDO(ctx, dnsAddr, fqdn)
		if err == nil {
			for _, v := range vals {
				if v == wantVal {
					return nil
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("TXT %s = %q not seen at %s", fqdn, wantVal, dnsAddr)
}
